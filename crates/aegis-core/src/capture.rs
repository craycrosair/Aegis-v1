// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! History for the proxy and Repeater: the recorder that writes captured
//! exchanges to the project database, and the views the UI reads back.

use std::sync::Arc;

use aegis_http::{decode_content, escape_for_display};
use aegis_model::{
    AegisError, BodyView, ErrorCode, ExchangeView, Highlight, HistoryQuery, HistoryRow,
    HistorySource, MessageView,
};
use aegis_proxy::{
    Origin, RecordError, RecordFuture, RecordedRequest, RecordedResponse, RecordedWsMessage,
    Recorder, WsSummary,
};
use aegis_store::{
    CapturedBody, CapturedRequest, CapturedResponse, ExchangeDetail, ExchangeSource, HistoryEntry,
    HistoryFilter, ProjectDb, StoredBody,
};
use tokio::sync::Semaphore;

/// History writes running on the blocking pool at once, across all
/// connections. More wait their turn; nothing is dropped.
pub(crate) const MAX_RECORD_WRITES: usize = 8;

/// Decoded text taken from one body for full-text search.
const SEARCH_BODY: usize = 1024 * 1024;
/// Largest decoded body worked out for search or display.
const DECODE_LIMIT: usize = 32 * 1024 * 1024;
/// Text shown for one body. The rest stays stored and is counted.
const DISPLAY_LIMIT: usize = 2 * 1024 * 1024;

/// Writes one project's exchanges. Each write runs on the blocking pool and
/// keeps its place until it ends, even if the caller gives up.
#[derive(Debug)]
pub(crate) struct StoreRecorder {
    db: Arc<ProjectDb>,
    slots: Arc<Semaphore>,
}

impl StoreRecorder {
    pub(crate) fn new(db: Arc<ProjectDb>, slots: Arc<Semaphore>) -> Self {
        Self { db, slots }
    }

    fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&ProjectDb) -> Result<T, aegis_store::StoreError> + Send + 'static,
    ) -> RecordFuture<'_, T> {
        let db = self.db.clone();
        let slots = self.slots.clone();
        Box::pin(async move {
            let slot = slots
                .acquire_owned()
                .await
                .map_err(|_| RecordError("the history writer has stopped".to_owned()))?;
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                work(&db)
            })
            .await
            .map_err(|_| RecordError("the history writer failed".to_owned()))?
            .map_err(|e| RecordError(e.to_string()))
        })
    }
}

impl Recorder for StoreRecorder {
    fn begin(&self, request: RecordedRequest) -> RecordFuture<'_, i64> {
        self.blocking(move |db| db.begin_exchange(&captured_request(request)))
    }

    fn complete(&self, id: i64, response: RecordedResponse) -> RecordFuture<'_, ()> {
        self.blocking(move |db| {
            let set_cookie_head = response
                .head
                .as_ref()
                .filter(|h| h.windows(10).any(|w| w.eq_ignore_ascii_case(b"set-cookie")))
                .cloned();
            db.complete_exchange(id, &captured_response(response))?;
            if let Some(head) = set_cookie_head
                && let Ok(entry) = db.exchange_entry(id)
                && entry.source == ExchangeSource::Proxy
                && entry.in_scope
                && let Ok(rules) = db.session_rules()
                && rules.iter().any(|r| {
                    r.enabled
                        && r.use_cookie_jar
                        && aegis_proxy::session::rule_matches_host(&r.host_pattern, &entry.host)
                })
            {
                crate::session::record_set_cookies(
                    db,
                    &head,
                    entry.scheme,
                    &entry.host,
                    &entry.path,
                );
            }
            Ok(())
        })
    }

    fn ws_message(&self, exchange_id: i64, message: RecordedWsMessage) -> RecordFuture<'_, ()> {
        self.blocking(move |db| {
            db.add_ws_message(exchange_id, &stored_ws(message))
                .map(|_| ())
        })
    }

    fn ws_finished(&self, exchange_id: i64, summary: WsSummary) -> RecordFuture<'_, ()> {
        self.blocking(move |db| {
            let mut line = format!(
                "WebSocket closed: {} message{} recorded",
                summary.recorded,
                if summary.recorded == 1 { "" } else { "s" }
            );
            if summary.not_recorded > 0 {
                line.push_str(&format!(", {} not recorded", summary.not_recorded));
            }
            if summary.unreadable {
                line.push_str(", part of the stream could not be read as WebSocket");
            }
            if summary.edited > 0 || summary.dropped > 0 {
                line.push_str(&format!(
                    "; in Intercept {} edited, {} dropped",
                    summary.edited, summary.dropped
                ));
            }
            db.append_exchange_note(exchange_id, &line)
        })
    }
}

fn stored_ws(m: RecordedWsMessage) -> aegis_store::StoredWsMessage {
    use aegis_http::WsKind;
    use aegis_store::WsMessageKind;
    aegis_store::StoredWsMessage {
        id: 0,
        from_client: m.from_client,
        kind: match m.kind {
            WsKind::Text => WsMessageKind::Text,
            WsKind::Binary => WsMessageKind::Binary,
            WsKind::Close => WsMessageKind::Close,
            WsKind::Ping => WsMessageKind::Ping,
            WsKind::Pong => WsMessageKind::Pong,
        },
        payload: m.data,
        size: m.size,
        truncated: m.truncated,
        compressed: m.compressed,
        inflate_failed: m.inflate_failed,
        lost_before: m.lost_before,
        at: m.at,
    }
}

fn body(body: aegis_proxy::Body) -> CapturedBody {
    CapturedBody {
        data: body.data,
        size: body.size,
        truncated: body.truncated,
    }
}

fn captured_request(r: RecordedRequest) -> CapturedRequest {
    let url = url(r.scheme, &r.host, r.port, &r.path);
    let search_text = search_text(&url, &r.head, r.body.as_ref().map(|b| &b.data[..]));
    CapturedRequest {
        source: match r.origin {
            Origin::Proxy => ExchangeSource::Proxy,
            Origin::Repeater => ExchangeSource::Repeater,
            Origin::Intruder => ExchangeSource::Intruder,
            Origin::Scanner => ExchangeSource::Scanner,
            Origin::Sequencer => ExchangeSource::Sequencer,
            Origin::Crawler => ExchangeSource::Crawler,
        },
        started_at: r.started_at,
        scheme: r.scheme,
        host: r.host,
        port: r.port,
        http_version: r.http_version,
        method: r.method,
        path: r.path,
        head: r.head,
        body: r.body.map(body),
        in_scope: r.in_scope,
        original: r.original,
        note: r.note,
        search_text,
    }
}

fn captured_response(r: RecordedResponse) -> CapturedResponse {
    let search_text = match &r.head {
        Some(head) => search_text("", head, r.body.as_ref().map(|b| &b.data[..])),
        None => String::new(),
    };
    CapturedResponse {
        duration_ms: r.duration_ms,
        hold_ms: r.hold_ms,
        remote_ip: r.remote_ip,
        upstream: r.upstream,
        http_version: r.http_version,
        status: r.status,
        mime: r.mime,
        head: r.head,
        body: r.body.map(body),
        original: r.original,
        note: r.note,
        error: r.error,
        search_text,
    }
}

fn url(scheme: aegis_model::Scheme, host: &str, port: u16, path: &str) -> String {
    let (name, default) = match scheme {
        aegis_model::Scheme::Http => ("http", 80),
        aegis_model::Scheme::Https => ("https", 443),
    };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default {
        format!("{name}://{host}{path}")
    } else {
        format!("{name}://{host}:{port}{path}")
    }
}

/// Every value of the header `name` in a stored head, joined with ", ".
pub(crate) fn header(head: &[u8], name: &str) -> Option<Vec<u8>> {
    let mut values: Vec<&[u8]> = Vec::new();
    for line in head.split(|&b| b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(name.as_bytes())
        {
            values.push(line[colon + 1..].trim_ascii());
        }
    }
    (!values.is_empty()).then(|| values.join(&b", "[..]))
}

/// The start of `bytes` as text, when it is text: valid UTF-8 (a character cut
/// off at the end is allowed) with no NUL.
fn text_of(bytes: &[u8], limit: usize) -> Option<&str> {
    let slice = &bytes[..bytes.len().min(limit)];
    let text = match std::str::from_utf8(slice) {
        Ok(text) => text,
        Err(e) if e.error_len().is_none() && bytes.len() > limit => {
            std::str::from_utf8(&slice[..e.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    (!text.contains('\0')).then_some(text)
}

/// What full-text search indexes for one message: its URL, start line and
/// headers, and the start of its body as text after removing content coding.
fn search_text(url: &str, head: &[u8], body: Option<&[u8]>) -> String {
    let mut text = String::new();
    if !url.is_empty() {
        text.push_str(url);
        text.push('\n');
    }
    text.push_str(&String::from_utf8_lossy(head));
    if let Some(body) = body.filter(|b| !b.is_empty()) {
        let coding = header(head, "content-encoding");
        let decoded = decode_content(coding.as_deref(), body, DECODE_LIMIT)
            .ok()
            .flatten();
        let plain = decoded.as_deref().unwrap_or(body);
        if let Some(body_text) = text_of(plain, SEARCH_BODY) {
            text.push('\n');
            text.push_str(body_text);
        }
    }
    text
}

fn source(source: ExchangeSource) -> HistorySource {
    match source {
        ExchangeSource::Proxy => HistorySource::Proxy,
        ExchangeSource::Repeater => HistorySource::Repeater,
        ExchangeSource::Operation => HistorySource::Operation,
        ExchangeSource::Import => HistorySource::Import,
        ExchangeSource::Intruder => HistorySource::Intruder,
        ExchangeSource::Scanner => HistorySource::Scanner,
        ExchangeSource::Sequencer => HistorySource::Sequencer,
        ExchangeSource::Crawler => HistorySource::Crawler,
    }
}

fn source_in(source: HistorySource) -> ExchangeSource {
    match source {
        HistorySource::Proxy => ExchangeSource::Proxy,
        HistorySource::Repeater => ExchangeSource::Repeater,
        HistorySource::Operation => ExchangeSource::Operation,
        HistorySource::Import => ExchangeSource::Import,
        HistorySource::Intruder => ExchangeSource::Intruder,
        HistorySource::Scanner => ExchangeSource::Scanner,
        HistorySource::Sequencer => ExchangeSource::Sequencer,
        HistorySource::Crawler => ExchangeSource::Crawler,
    }
}

pub(crate) fn row(e: HistoryEntry) -> HistoryRow {
    HistoryRow {
        id: e.id,
        source: source(e.source),
        started_at: e.started_at,
        duration_ms: e.duration_ms,
        hold_ms: e.hold_ms,
        scheme: e.scheme,
        host: e.host,
        port: e.port,
        remote_ip: e.remote_ip,
        upstream: e.upstream,
        http_version: e.http_version,
        method: e.method,
        path: e.path,
        status: e.status,
        mime: e.mime,
        request_size: e.request_size,
        response_size: e.response_size,
        in_scope: e.in_scope,
        error: e.error,
        note: e.note,
        edited: e.edited,
        comment: e.comment,
        highlight: e.highlight.map(highlight_out),
        tags: e.tags,
    }
}

pub(crate) const fn highlight_out(h: aegis_store::Highlight) -> Highlight {
    use aegis_store::Highlight as S;
    match h {
        S::Red => Highlight::Red,
        S::Orange => Highlight::Orange,
        S::Yellow => Highlight::Yellow,
        S::Green => Highlight::Green,
        S::Cyan => Highlight::Cyan,
        S::Blue => Highlight::Blue,
        S::Pink => Highlight::Pink,
        S::Gray => Highlight::Gray,
    }
}

pub(crate) const fn highlight_in(h: Highlight) -> aegis_store::Highlight {
    use aegis_store::Highlight as S;
    match h {
        Highlight::Red => S::Red,
        Highlight::Orange => S::Orange,
        Highlight::Yellow => S::Yellow,
        Highlight::Green => S::Green,
        Highlight::Cyan => S::Cyan,
        Highlight::Blue => S::Blue,
        Highlight::Pink => S::Pink,
        Highlight::Gray => S::Gray,
    }
}

fn trimmed(value: Option<String>) -> Option<String> {
    value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

pub(crate) fn filter(query: HistoryQuery) -> Result<HistoryFilter, AegisError> {
    if query.status_class.is_some_and(|c| !(1..=5).contains(&c)) {
        return Err(AegisError {
            code: ErrorCode::InvalidInput,
            message: "the status class must be 1 to 5".to_owned(),
        });
    }
    Ok(HistoryFilter {
        host: trimmed(query.host).map(|h| h.to_ascii_lowercase()),
        method: trimmed(query.method).map(|m| m.to_ascii_uppercase()),
        status: query.status,
        from: query.from,
        to: query.to,
        path_prefix: None,
        url_contains: trimmed(query.url_contains),
        mime: trimmed(query.mime).map(|m| m.to_ascii_lowercase()),
        in_scope: query.in_scope,
        status_class: query.status_class,
        text: trimmed(query.text),
        tag: trimmed(query.tag).map(|t| t.to_lowercase()),
        highlight: query.highlight.map(highlight_in),
        annotated: query.annotated,
        source: query.source.map(source_in),
        sources: query
            .sources
            .unwrap_or_default()
            .into_iter()
            .map(source_in)
            .fold(Vec::new(), |mut seen, s| {
                if !seen.contains(&s) {
                    seen.push(s);
                }
                seen
            }),
        not_source: None,
    })
}

/// The first `limit` bytes as display text, and whether that was all.
fn shown(bytes: &[u8], limit: usize) -> (String, bool) {
    if bytes.len() <= limit {
        return (escape_for_display(bytes), false);
    }
    // Back off to a character boundary where the text is UTF-8.
    let mut end = limit;
    while end > limit.saturating_sub(3) && std::str::from_utf8(&bytes[..end]).is_err() {
        end -= 1;
    }
    if std::str::from_utf8(&bytes[..end]).is_err() {
        end = limit;
    }
    (escape_for_display(&bytes[..end]), true)
}

/// Bytes of body in a message of `total` bytes with this head.
pub(crate) fn body_size(head: &[u8], total: Option<i64>) -> u64 {
    let head = u64::try_from(head.len()).unwrap_or(u64::MAX);
    u64::try_from(total.unwrap_or(0))
        .unwrap_or(0)
        .saturating_sub(head)
}

fn body_view(head: &[u8], body: Option<StoredBody>, total: Option<i64>) -> Option<BodyView> {
    let Some(stored) = body else {
        // Counted but not stored, or no body at all.
        let size = body_size(head, total);
        return (size > 0).then(|| BodyView {
            size,
            truncated: false,
            stored: false,
            raw: String::new(),
            raw_shortened: false,
            decoded: None,
            decoded_shortened: false,
            decode_problem: None,
            binary: false,
        });
    };
    let (raw, raw_shortened) = shown(&stored.data, DISPLAY_LIMIT);
    let coding = header(head, "content-encoding");
    let (decoded, decode_problem) =
        match decode_content(coding.as_deref(), &stored.data, DECODE_LIMIT) {
            Ok(decoded) => (decoded, None),
            Err(e) if stored.truncated => (
                None,
                Some(format!(
                    "only the start of the body was kept, so it cannot be decoded ({e})"
                )),
            ),
            Err(e) => (None, Some(e.to_string())),
        };
    let plain = decoded.as_deref().unwrap_or(&stored.data);
    let binary = !plain.is_empty() && text_of(plain, DISPLAY_LIMIT).is_none();
    let (decoded, decoded_shortened) = match decoded.as_deref() {
        Some(d) => {
            let (text, short) = shown(d, DISPLAY_LIMIT);
            (Some(text), short)
        }
        None => (None, false),
    };
    Some(BodyView {
        size: stored.size,
        truncated: stored.truncated,
        stored: true,
        raw,
        raw_shortened,
        decoded,
        decoded_shortened,
        decode_problem,
        binary,
    })
}

pub(crate) fn exchange_view(detail: ExchangeDetail) -> ExchangeView {
    let request_body = body_view(
        &detail.request_head,
        detail.request_body,
        Some(detail.entry.request_size),
    );
    let response = detail.response_head.map(|head| MessageView {
        body: body_view(&head, detail.response_body, detail.entry.response_size),
        head: escape_for_display(&head),
    });
    ExchangeView {
        request: MessageView {
            head: escape_for_display(&detail.request_head),
            body: request_body,
        },
        response,
        original_request: detail.original_request.map(|o| shown(&o, DISPLAY_LIMIT).0),
        original_response: detail.original_response.map(|o| shown(&o, DISPLAY_LIMIT).0),
        row: row(detail.entry),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_are_found_case_insensitively_and_joined() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\ncontent-encoding:br\r\n\r\n";
        assert_eq!(header(head, "Content-Encoding").unwrap(), b"gzip, br");
        assert_eq!(header(head, "x"), None);
        // The start line is never a header.
        assert_eq!(header(b"GET /a:b HTTP/1.1\r\n\r\n", "GET /a"), None);
    }

    #[test]
    fn text_detection_allows_a_cut_character_only_at_the_cut() {
        assert_eq!(text_of(b"abc", 10), Some("abc"));
        assert_eq!(text_of("é".as_bytes(), 1), Some(""));
        assert_eq!(text_of(b"a\xffb", 10), None);
        assert_eq!(text_of(b"a\0b", 10), None);
    }

    #[test]
    fn search_text_holds_url_headers_and_decoded_body() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n";
        let text = search_text("https://a.test/x", head, Some(b"needle"));
        assert!(text.contains("https://a.test/x"));
        assert!(text.contains("Content-Type"));
        assert!(text.contains("needle"));
        assert!(!search_text("", head, Some(b"\0\x01\x02")).contains('\0'));
    }

    #[test]
    fn urls_omit_default_ports_and_bracket_addresses() {
        use aegis_model::Scheme;
        assert_eq!(url(Scheme::Https, "a.test", 443, "/"), "https://a.test/");
        assert_eq!(
            url(Scheme::Http, "a.test", 8080, "/"),
            "http://a.test:8080/"
        );
        assert_eq!(url(Scheme::Http, "::1", 80, "/"), "http://[::1]/");
    }

    #[test]
    fn long_bodies_are_shown_in_part_and_marked() {
        let (text, short) = shown(&[b'a'; 10], 4);
        assert_eq!((text.as_str(), short), ("aaaa", true));
        let (text, short) = shown("aé".as_bytes(), 2);
        assert_eq!((text.as_str(), short), ("a", true));
    }
}
