// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Repeater following a redirect. The next request is worked out from the
//! exchange as it was recorded, so what was really sent (after session
//! handling and variables) is what is followed. Each hop is a Repeater send of
//! its own: checked against the scope and paced at the point it is sent, and
//! recorded in history with a note naming the exchange it came from.
//!
//! The next request keeps the method and body for 307 and 308. A 303 becomes
//! GET (HEAD stays HEAD), and so does a POST answered with 301 or 302, as
//! browsers do; the body and its headers then go. When the redirect leaves
//! the host, or goes from https to http, the `Cookie` header goes, and when
//! it leaves the origin, so do `Authorization` and `Proxy-Authorization`. Cookies the redirect sets are
//! added only when the operator has ticked that setting; one that Max-Age or
//! Expires says has expired removes the cookie of that name instead.

use aegis_http::escape_for_display;
use aegis_model::{
    ErrorCode, RedirectFollow, RepeaterFollowed, RepeaterHop, RepeaterRedirect, RepeaterResponse,
    RepeaterSettings, Scheme,
};
use aegis_net::CancellationToken;
use aegis_proxy::repeater::{RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_scope::{Destination, Host};
use aegis_store::{ExchangeDetail, ExchangeSource, ProjectDb};

use crate::capture::StoreRecorder;
use crate::live::blocking;
use crate::session::SessionTool;
use crate::{Aegis, Result, error, from_store};

/// The request a redirect response asks for, not sent yet.
#[derive(Debug, Clone)]
pub(crate) struct NextHop {
    pub(crate) status: u16,
    pub(crate) method: String,
    pub(crate) destination: Destination,
    pub(crate) same_host: bool,
    pub(crate) request: RepeaterRequest,
}

const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

fn lines(head: &[u8]) -> impl Iterator<Item = &[u8]> {
    head.split(|&b| b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
}

/// Header values by name, case-insensitive, trimmed.
fn values<'a>(head: &'a [u8], name: &'a str) -> impl Iterator<Item = String> + 'a {
    lines(head).skip(1).filter_map(move |line| {
        let colon = line.iter().position(|&b| b == b':')?;
        line[..colon]
            .trim_ascii()
            .eq_ignore_ascii_case(name.as_bytes())
            .then(|| String::from_utf8_lossy(line[colon + 1..].trim_ascii()).into_owned())
    })
}

fn host_text(host: &Host) -> String {
    match host {
        Host::Ip(std::net::IpAddr::V6(ip)) => ip.to_string(),
        other => other.to_string(),
    }
}

/// One cookie a redirect sets, as far as following needs it.
struct SetCookie {
    name: String,
    value: String,
    domain: Option<String>,
    path: Option<String>,
    secure: bool,
    delete: bool,
}

/// Seconds since the Unix epoch for a civil date (proleptic Gregorian).
fn unix_seconds(year: i64, month: i64, day: i64, hour: i64, minute: i64, second: i64) -> i64 {
    // Howard Hinnant's days_from_civil.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hour * 3_600 + minute * 60 + second
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Leading ASCII digits of `token`, at least `min` and at most `max` of
/// them, and only when what follows (if anything) starts with a non-digit.
fn leading_number(token: &str, min: usize, max: usize) -> Option<i64> {
    let digits = token.bytes().take_while(u8::is_ascii_digit).count();
    (min..=max)
        .contains(&digits)
        .then(|| token[..digits].parse().ok())
        .flatten()
}

/// One or two digits and nothing else, as an hour or minute field.
fn all_digits(field: &str) -> Option<i64> {
    ((1..=2).contains(&field.len()) && field.bytes().all(|b| b.is_ascii_digit()))
        .then(|| field.parse().ok())
        .flatten()
}

/// A cookie date as RFC 6265 section 5.1.1 reads it, as seconds since the
/// Unix epoch; `None` when it is not one. The algorithm accepts the date forms
/// servers send in practice (RFC 1123, RFC 850, asctime and their variants).
fn cookie_date(value: &str) -> Option<i64> {
    let delimiter = |c: char| matches!(c, '\t' | '\x20'..='\x2F' | '\x3B'..='\x40' | '\x5B'..='\x60' | '\x7B'..='\x7E');
    let (mut time, mut day, mut month, mut year) = (None, None, None, None);
    for token in value.split(delimiter).filter(|t| !t.is_empty()) {
        if time.is_none() {
            let mut fields = token.splitn(3, ':');
            if let (Some(h), Some(m), Some(rest)) = (fields.next(), fields.next(), fields.next())
                && let (Some(h), Some(m), Some(sec)) =
                    (all_digits(h), all_digits(m), leading_number(rest, 1, 2))
            {
                time = Some((h, m, sec));
                continue;
            }
        }
        if day.is_none()
            && let Some(d) = leading_number(token, 1, 2)
        {
            day = Some(d);
            continue;
        }
        if month.is_none() && token.len() >= 3 {
            const MONTHS: [&str; 12] = [
                "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
            ];
            if let Some(m) = token
                .get(..3)
                .and_then(|p| MONTHS.iter().position(|m| p.eq_ignore_ascii_case(m)))
            {
                month = Some(i64::try_from(m).ok()? + 1);
                continue;
            }
        }
        if year.is_none()
            && let Some(y) = leading_number(token, 2, 4)
        {
            year = Some(y);
        }
    }
    let (hour, minute, second) = time?;
    let (day, month, mut year) = (day?, month?, year?);
    if (70..=99).contains(&year) {
        year += 1900;
    } else if (0..=69).contains(&year) {
        year += 2000;
    }
    if year < 1601 || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    Some(unix_seconds(year, month, day, hour, minute, second))
}

fn now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A cookie from a `Set-Cookie` value. It is a deletion when Max-Age is zero
/// or less, or, without a Max-Age, when Expires is at or before `now`
/// (RFC 6265 section 5.2: Max-Age wins over Expires).
fn parse_set_cookie(value: &str, now: i64) -> Option<SetCookie> {
    let mut parts = value.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() || name.contains([' ', '\t', ',']) {
        return None;
    }
    let mut cookie = SetCookie {
        name: name.to_owned(),
        value: value.trim().to_owned(),
        domain: None,
        path: None,
        secure: false,
        delete: false,
    };
    let mut max_age: Option<i64> = None;
    let mut expires: Option<i64> = None;
    for attribute in parts {
        let (key, val) = attribute
            .split_once('=')
            .map_or((attribute.trim(), ""), |(k, v)| (k.trim(), v.trim()));
        if key.eq_ignore_ascii_case("domain") && !val.is_empty() {
            cookie.domain = Some(val.trim_start_matches('.').to_ascii_lowercase());
        } else if key.eq_ignore_ascii_case("path") && val.starts_with('/') {
            cookie.path = Some(val.to_owned());
        } else if key.eq_ignore_ascii_case("secure") {
            cookie.secure = true;
        } else if key.eq_ignore_ascii_case("max-age") {
            // A leading digit or '-' and digits after it; anything else is
            // ignored. A number too long to hold is far in the future.
            let body = val.strip_prefix('-').unwrap_or(val);
            if !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit()) {
                max_age = Some(val.parse::<i64>().unwrap_or(if val.starts_with('-') {
                    i64::MIN
                } else {
                    i64::MAX
                }));
            }
        } else if key.eq_ignore_ascii_case("expires") {
            // The last valid one counts; an invalid one is ignored.
            if let Some(at) = cookie_date(val) {
                expires = Some(at);
            }
        }
    }
    cookie.delete = match (max_age, expires) {
        (Some(age), _) => age <= 0,
        (None, Some(at)) => at <= now,
        (None, None) => false,
    };
    Some(cookie)
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Whether a cookie set by a response from `from` goes with a request to
/// `to` (RFC 6265 domain, path and Secure rules; a cookie whose Domain does
/// not cover the host that set it is ignored, as browsers ignore it).
fn cookie_applies(cookie: &SetCookie, from: &Destination, to: &Destination) -> bool {
    let from_host = host_text(from.host()).to_ascii_lowercase();
    let to_host = host_text(to.host()).to_ascii_lowercase();
    let host_ok = match &cookie.domain {
        Some(domain) => {
            matches!(from.host(), Host::Domain(_))
                && domain_matches(&from_host, domain)
                && domain_matches(&to_host, domain)
        }
        None => from_host == to_host,
    };
    let path_ok = cookie.path.as_deref().is_none_or(|p| {
        to.path() == p
            || to
                .path()
                .strip_prefix(p)
                .is_some_and(|rest| p.ends_with('/') || rest.starts_with('/'))
    });
    host_ok && path_ok && (!cookie.secure || to.scheme() == Scheme::Https)
}

/// The next request a recorded exchange's redirect asks for: `None` when the
/// response is not a redirect, and `Err` (a sentence) when it is one that
/// cannot be followed.
pub(crate) fn next_hop(
    detail: &ExchangeDetail,
    cookies: bool,
) -> std::result::Result<Option<NextHop>, String> {
    next_hop_at(detail, cookies, now_seconds())
}

/// `next_hop` with the clock given, for cookies' Expires.
fn next_hop_at(
    detail: &ExchangeDetail,
    cookies: bool,
    now: i64,
) -> std::result::Result<Option<NextHop>, String> {
    let entry = &detail.entry;
    let Some(status) = entry.status.filter(|s| REDIRECTS.contains(s)) else {
        return Ok(None);
    };
    let Some(response_head) = &detail.response_head else {
        return Ok(None);
    };
    let mut locations: Vec<String> = values(response_head, "location").collect();
    locations.dedup();
    let location = match locations.as_slice() {
        [] => return Ok(None),
        [one] => one.clone(),
        _ => {
            return Err(
                "the response has two different Location headers, so it is not followed".to_owned(),
            );
        }
    };

    let head = std::str::from_utf8(&detail.request_head)
        .map_err(|_| "the request's head is not text, so it cannot be followed".to_owned())?;
    let eol = if head.contains("\r\n") { "\r\n" } else { "\n" };
    let mut head_lines = head.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l));
    let first = head_lines.next().unwrap_or_default();
    let mut parts = first.split(' ');
    let method = parts.next().unwrap_or_default().to_owned();
    let target = parts.next().unwrap_or("/");
    let version = parts.next().unwrap_or("HTTP/1.1");
    let host = entry.host.trim_start_matches('[').trim_end_matches(']');
    let authority = if host.contains(':') {
        format!("[{host}]:{}", entry.port)
    } else {
        format!("{host}:{}", entry.port)
    };
    let current = if target.starts_with("http://") || target.starts_with("https://") {
        Destination::parse(target)
    } else {
        let path = if target.starts_with('/') { target } else { "/" };
        Destination::parse(&format!("{}://{authority}{path}", entry.scheme.as_str()))
    }
    .map_err(|e| format!("the request's address could not be read ({e})"))?;
    let next = current
        .join(&location)
        .map_err(|e| format!("the redirect points to an address Aegis cannot use ({e})"))?;

    let becomes_get = (status == 303 && !method.eq_ignore_ascii_case("HEAD"))
        || (matches!(status, 301 | 302) && method.eq_ignore_ascii_case("POST"));
    let next_method = if becomes_get {
        "GET".to_owned()
    } else {
        method
    };
    let body: Vec<u8> = if becomes_get {
        Vec::new()
    } else {
        match &detail.request_body {
            Some(body) if body.truncated => {
                return Err(
                    "only the start of the request's body was kept, so the redirect, \
                            which sends it again, cannot be followed"
                        .to_owned(),
                );
            }
            Some(body) => body.data.clone(),
            None => Vec::new(),
        }
    };

    let same_host = current.host() == next.host();
    let same_origin = current.origin() == next.origin();
    // The recorded Cookie header can hold Secure cookies, which must never go
    // in cleartext, and it does not say which they are: an https to http
    // redirect drops it whole (review R-1).
    let downgrade = current.scheme() == Scheme::Https && next.scheme() == Scheme::Http;
    let keep_cookies = same_host && !downgrade;
    let http2 = entry.http_version == "HTTP/2" && next.scheme() == Scheme::Https;
    let protocol = if http2 {
        RepeaterProtocol::Http2
    } else {
        RepeaterProtocol::Http1
    };
    let version = if http2 {
        "HTTP/2"
    } else if version.starts_with("HTTP/1") {
        version
    } else {
        "HTTP/1.1"
    };

    let mut headers: Vec<String> = Vec::new();
    let mut cookie_at: Option<usize> = None;
    let mut cookie_pairs: Vec<(String, String)> = Vec::new();
    let mut has_host = false;
    for line in head_lines.take_while(|l| !l.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "transfer-encoding" | "content-length" => continue,
            "content-type" | "content-encoding" if becomes_get => continue,
            "authorization" | "proxy-authorization" if !same_origin => continue,
            "cookie" => {
                if keep_cookies {
                    for pair in value.split(';') {
                        if let Some((k, v)) = pair.split_once('=') {
                            cookie_pairs.push((k.trim().to_owned(), v.trim().to_owned()));
                        }
                    }
                }
                cookie_at.get_or_insert(headers.len());
                continue;
            }
            "host" => {
                has_host = true;
                headers.push(format!("{}: {}", name.trim(), next.authority()));
                continue;
            }
            _ => {}
        }
        headers.push(line.to_owned());
    }
    if !has_host {
        headers.insert(0, format!("Host: {}", next.authority()));
    }
    if cookies {
        for set in values(response_head, "set-cookie").filter_map(|v| parse_set_cookie(&v, now)) {
            if !cookie_applies(&set, &current, &next) {
                continue;
            }
            cookie_pairs.retain(|(k, _)| *k != set.name);
            if !set.delete {
                cookie_pairs.push((set.name, set.value));
            }
        }
    }
    if !cookie_pairs.is_empty() {
        let line = format!(
            "Cookie: {}",
            cookie_pairs
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ")
        );
        let at = cookie_at.unwrap_or(headers.len()).min(headers.len());
        headers.insert(at, line);
    }
    if !body.is_empty() {
        headers.push(format!("Content-Length: {}", body.len()));
    }

    let mut text = format!("{next_method} {} {version}{eol}", next.request_target());
    for line in &headers {
        text.push_str(line);
        text.push_str(eol);
    }
    text.push_str(eol);
    let mut request = text.into_bytes();
    request.extend_from_slice(&body);

    Ok(Some(NextHop {
        status,
        method: next_method,
        request: RepeaterRequest {
            scheme: next.scheme(),
            host: host_text(next.host()),
            port: next.port(),
            protocol,
            request,
            update_length: false,
            note: Some(format!(
                "Followed the {status} redirect from exchange {}",
                entry.id
            )),
        },
        same_host,
        destination: next,
    }))
}

impl Aegis {
    /// How the project's Repeater follows redirects.
    pub fn repeater_settings(&self, id: &aegis_model::ProjectId) -> Result<RepeaterSettings> {
        self.db(id)?.repeater_settings().map_err(from_store)
    }

    /// Changes how Repeater follows redirects. Audited.
    pub fn set_repeater_settings(
        &self,
        id: &aegis_model::ProjectId,
        settings: RepeaterSettings,
    ) -> Result<RepeaterSettings> {
        let result = self
            .db(id)
            .and_then(|db| db.set_repeater_settings(settings).map_err(from_store))
            .map(|()| settings);
        self.audited("repeater_settings_set", Some(id), result)
    }

    /// Follows the redirect a Repeater response asks for: one hop, sent and
    /// recorded like any Repeater send. Only a Repeater exchange can be
    /// followed this way.
    pub async fn repeater_follow(
        &self,
        id: &aegis_model::ProjectId,
        exchange_id: i64,
    ) -> Result<RepeaterFollowed> {
        let result = async {
            let db = self.db(id)?;
            let (detail, settings) = {
                let db = db.clone();
                blocking(move || {
                    Ok((
                        db.exchange_detail(exchange_id).map_err(from_store)?,
                        db.repeater_settings().map_err(from_store)?,
                    ))
                })
                .await?
            };
            if detail.entry.source != ExchangeSource::Repeater {
                return Err(error(
                    ErrorCode::InvalidInput,
                    "only a response Repeater received can be followed here",
                ));
            }
            let next = match next_hop(&detail, settings.cookies) {
                Ok(Some(next)) => next,
                Ok(None) => {
                    return Err(error(
                        ErrorCode::InvalidInput,
                        "this response is not a redirect with a Location to follow",
                    ));
                }
                Err(reason) => return Err(error(ErrorCode::InvalidInput, reason)),
            };
            let recorder = StoreRecorder::new(db.clone(), self.inner()?.record_slots.clone());
            let cancel = CancellationToken::new();
            let hop = self
                .send_hop(id, &recorder, next, &cancel)
                .await
                .map_err(|e| sent_error(&e))?;
            let (redirect, follow_note) = self.redirect_after(id, &db, &hop, settings).await?;
            Ok(RepeaterFollowed {
                hop,
                redirect,
                follow_note,
            })
        }
        .await;
        self.audited("repeater_follow", Some(id), result)
    }

    /// Sends one hop and describes it.
    pub(crate) async fn send_hop(
        &self,
        id: &aegis_model::ProjectId,
        recorder: &StoreRecorder,
        next: NextHop,
        cancel: &CancellationToken,
    ) -> std::result::Result<RepeaterHop, RepeaterError> {
        let request_text = escape_for_display(&next.request.request);
        let sent = self
            .send_with_session(
                id,
                aegis_proxy::Origin::Repeater,
                SessionTool::Repeater,
                recorder,
                next.request,
                cancel,
            )
            .await?;
        let (response, error_text) = match sent.response {
            Ok(r) => (
                Some(RepeaterResponse {
                    http_version: r.http_version,
                    status: r.status,
                    text: escape_for_display(&r.text),
                    body_size: r.body_size,
                    body_truncated: r.body_truncated,
                }),
                None,
            ),
            Err(reason) => (None, Some(reason)),
        };
        Ok(RepeaterHop {
            exchange_id: sent.exchange_id,
            duration_ms: sent.duration_ms,
            method: next.method,
            url: next.destination.url(),
            request: request_text,
            response,
            error: error_text,
        })
    }

    /// The redirect a recorded exchange asks for, described for the operator,
    /// or why it cannot be followed.
    pub(crate) async fn redirect_of(
        &self,
        id: &aegis_model::ProjectId,
        db: &std::sync::Arc<ProjectDb>,
        exchange_id: i64,
        cookies: bool,
    ) -> Result<std::result::Result<Option<(NextHop, RepeaterRedirect)>, String>> {
        let detail = {
            let db = db.clone();
            blocking(move || db.exchange_detail(exchange_id).map_err(from_store)).await?
        };
        Ok(match next_hop(&detail, cookies) {
            Ok(Some(next)) => {
                let url = next.destination.url();
                let in_scope = self.check_scope(id, &url)?.allowed;
                let view = RepeaterRedirect {
                    from_exchange: exchange_id,
                    status: next.status,
                    method: next.method.clone(),
                    url,
                    same_host: next.same_host,
                    in_scope,
                };
                Ok(Some((next, view)))
            }
            Ok(None) => Ok(None),
            Err(reason) => Err(reason),
        })
    }

    async fn redirect_after(
        &self,
        id: &aegis_model::ProjectId,
        db: &std::sync::Arc<ProjectDb>,
        hop: &RepeaterHop,
        settings: RepeaterSettings,
    ) -> Result<(Option<RepeaterRedirect>, Option<String>)> {
        if hop.response.is_none() {
            return Ok((None, None));
        }
        Ok(
            match self
                .redirect_of(id, db, hop.exchange_id, settings.cookies)
                .await?
            {
                Ok(next) => (next.map(|(_, view)| view), None),
                Err(reason) => (None, Some(reason)),
            },
        )
    }

    /// After an operator's send: follows redirects on their own as the
    /// project's Repeater settings allow, at most `max_redirects` of them.
    /// Returns the hops, the redirect left to follow by hand, and why the
    /// following stopped. A hop that fails ends the following; the send that
    /// started it stands.
    pub(crate) async fn follow_on_their_own(
        &self,
        id: &aegis_model::ProjectId,
        db: &std::sync::Arc<ProjectDb>,
        recorder: &StoreRecorder,
        first: i64,
        cancel: &CancellationToken,
    ) -> Result<(Vec<RepeaterHop>, Option<RepeaterRedirect>, Option<String>)> {
        let (settings, limit) = {
            let db = db.clone();
            blocking(move || {
                Ok((
                    db.repeater_settings().map_err(from_store)?,
                    db.settings().map_err(from_store)?.max_redirects,
                ))
            })
            .await?
        };
        let mut hops = Vec::new();
        let mut last = first;
        loop {
            let (next, view) = match self.redirect_of(id, db, last, settings.cookies).await? {
                Ok(Some(found)) => found,
                Ok(None) => return Ok((hops, None, None)),
                Err(reason) => return Ok((hops, None, Some(reason))),
            };
            let stop = match settings.follow {
                RedirectFollow::Never => return Ok((hops, Some(view), None)),
                RedirectFollow::SameHost if !view.same_host => Some(
                    "Not followed on its own: it leaves the host. Follow it by hand to send it."
                        .to_owned(),
                ),
                _ if !view.in_scope => {
                    Some("Not followed: the scope does not allow where it points.".to_owned())
                }
                _ if hops.len() >= usize::from(limit) => Some(format!(
                    "Stopped after {limit} redirects, the project's limit in Settings, Request limits."
                )),
                _ => None,
            };
            if let Some(note) = stop {
                return Ok((hops, Some(view), Some(note)));
            }
            match self.send_hop(id, recorder, next, cancel).await {
                Ok(hop) => {
                    let answered = hop.response.is_some();
                    last = hop.exchange_id;
                    hops.push(hop);
                    if !answered {
                        return Ok((hops, None, None));
                    }
                }
                Err(e) => {
                    let reason = sent_error(&e).message;
                    return Ok((
                        hops,
                        Some(view),
                        Some(format!("The redirect was not followed: {reason}")),
                    ));
                }
            }
        }
    }
}

/// How a send that was not made reads to the operator.
pub(crate) fn sent_error(e: &RepeaterError) -> aegis_model::AegisError {
    match e {
        RepeaterError::OutOfScope(_) => error(ErrorCode::OutOfScope, e.to_string()),
        RepeaterError::Invalid(_) => error(ErrorCode::InvalidInput, e.to_string()),
        RepeaterError::PolicyUnavailable | RepeaterError::Record(_) => {
            error(ErrorCode::Internal, e.to_string())
        }
        RepeaterError::Cancelled => error(ErrorCode::Cancelled, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_store::{HistoryEntry, StoredBody};

    fn detail(request: &str, body: Option<&str>, status: u16, response: &str) -> ExchangeDetail {
        ExchangeDetail {
            entry: HistoryEntry {
                id: 7,
                source: ExchangeSource::Repeater,
                redirect_of: None,
                started_at: 0,
                duration_ms: Some(1),
                scheme: Scheme::Https,
                host: "app.test".to_owned(),
                port: 443,
                remote_ip: None,
                http_version: "HTTP/1.1".to_owned(),
                method: "POST".to_owned(),
                path: "/login".to_owned(),
                status: Some(status),
                mime: None,
                request_size: 0,
                response_size: None,
                in_scope: true,
                error: None,
                note: None,
                edited: false,
                comment: None,
                highlight: None,
                tags: Vec::new(),
                hold_ms: None,
                upstream: None,
            },
            request_head: request.as_bytes().to_vec(),
            request_body: body.map(|b| StoredBody {
                data: b.as_bytes().to_vec(),
                size: b.len() as u64,
                truncated: false,
            }),
            response_head: Some(response.as_bytes().to_vec()),
            response_body: None,
            original_request: None,
            original_response: None,
        }
    }

    const POST: &str = "POST /login HTTP/1.1\r\nHost: app.test\r\nAuthorization: Basic eDp5\r\n\
                        Cookie: a=1\r\nContent-Type: application/x-www-form-urlencoded\r\n\
                        Content-Length: 7\r\n\r\n";

    fn text(hop: &NextHop) -> String {
        String::from_utf8(hop.request.request.clone()).unwrap()
    }

    #[test]
    fn a_post_answered_with_302_becomes_a_get_without_its_body() {
        let d = detail(
            POST,
            Some("u=a&p=b"),
            302,
            "HTTP/1.1 302 Found\r\nLocation: /home?x=1\r\n\r\n",
        );
        let hop = next_hop(&d, false).unwrap().unwrap();
        assert_eq!(hop.method, "GET");
        assert_eq!(hop.destination.url(), "https://app.test/home?x=1");
        assert!(hop.same_host);
        assert_eq!(
            text(&hop),
            "GET /home?x=1 HTTP/1.1\r\nHost: app.test\r\nAuthorization: Basic eDp5\r\nCookie: a=1\r\n\r\n"
        );
        assert_eq!(
            hop.request.note.as_deref(),
            Some("Followed the 302 redirect from exchange 7")
        );
    }

    #[test]
    fn a_307_keeps_the_method_and_body() {
        let d = detail(
            POST,
            Some("u=a&p=b"),
            307,
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: login2\r\n\r\n",
        );
        let hop = next_hop(&d, false).unwrap().unwrap();
        assert_eq!(hop.method, "POST");
        let t = text(&hop);
        assert!(t.starts_with("POST /login2 HTTP/1.1\r\n"), "{t}");
        assert!(t.contains("Content-Type: application/x-www-form-urlencoded\r\n"));
        assert!(t.ends_with("Content-Length: 7\r\n\r\nu=a&p=b"), "{t}");
    }

    #[test]
    fn leaving_the_host_drops_cookies_and_credentials() {
        let d = detail(
            POST,
            None,
            303,
            "HTTP/1.1 303 See Other\r\nLocation: https://sso.test:8443/start\r\n\r\n",
        );
        let hop = next_hop(&d, false).unwrap().unwrap();
        assert!(!hop.same_host);
        assert_eq!(hop.request.host, "sso.test");
        assert_eq!(hop.request.port, 8443);
        let t = text(&hop);
        assert!(t.contains("Host: sso.test:8443\r\n"), "{t}");
        assert!(!t.contains("Authorization"), "{t}");
        assert!(!t.contains("Cookie"), "{t}");
    }

    #[test]
    fn a_downgrade_to_http_on_the_same_host_sends_no_cookie_or_credentials() {
        // Review R-1: the recorded Cookie header may hold Secure cookies.
        let response = "HTTP/1.1 301 Moved\r\nLocation: http://app.test/\r\n\
                        Set-Cookie: secure=1; Secure\r\n\
                        Set-Cookie: plain=1\r\n\r\n";
        let d = detail(POST, None, 301, response);
        let hop = next_hop(&d, true).unwrap().unwrap();
        assert!(hop.same_host);
        let t = text(&hop);
        assert!(!t.contains("a=1"), "{t}");
        assert!(!t.contains("secure=1"), "{t}");
        assert!(!t.contains("Authorization"), "{t}");
        // A cookie the redirect sets without Secure may go to http, as in a
        // browser.
        assert!(t.contains("Cookie: plain=1\r\n"), "{t}");
        let t = text(&next_hop(&d, false).unwrap().unwrap());
        assert!(!t.contains("Cookie"), "{t}");
    }

    #[test]
    fn an_upgrade_to_https_on_the_same_host_keeps_cookies_but_not_credentials() {
        let mut d = detail(
            POST,
            None,
            301,
            "HTTP/1.1 301 Moved\r\nLocation: https://app.test/\r\n\r\n",
        );
        d.entry.scheme = Scheme::Http;
        d.entry.port = 80;
        let t = text(&next_hop(&d, false).unwrap().unwrap());
        assert!(t.contains("Cookie: a=1"), "{t}");
        assert!(!t.contains("Authorization"), "{t}");
    }

    #[test]
    fn cookies_the_redirect_sets_go_only_when_ticked_and_only_where_they_apply() {
        let response = "HTTP/1.1 302 Found\r\nLocation: /home\r\n\
                        Set-Cookie: session=abc; Path=/; HttpOnly\r\n\
                        Set-Cookie: a=; Max-Age=0\r\n\
                        Set-Cookie: other=1; Domain=elsewhere.test\r\n\
                        Set-Cookie: admin=1; Path=/admin\r\n\r\n";
        let d = detail(POST, None, 302, response);
        let off = text(&next_hop(&d, false).unwrap().unwrap());
        assert!(
            off.contains("Cookie: a=1\r\n") && !off.contains("session"),
            "{off}"
        );
        let on = text(&next_hop(&d, true).unwrap().unwrap());
        assert!(on.contains("Cookie: session=abc\r\n"), "{on}");
        assert!(!on.contains("other=") && !on.contains("admin="), "{on}");
    }

    #[test]
    fn cookie_dates_are_read_as_rfc_6265_reads_them() {
        let at = unix_seconds(2015, 10, 21, 7, 28, 0);
        assert_eq!(at, 1_445_412_480);
        for form in [
            "Wed, 21 Oct 2015 07:28:00 GMT",
            "Wednesday, 21-Oct-15 07:28:00 GMT",
            "Wed Oct 21 07:28:00 2015",
            "21 oct 2015 7:28:00",
            "Wed, 21-Oct-2015 07:28:00 GMT",
        ] {
            assert_eq!(cookie_date(form), Some(at), "{form}");
        }
        assert_eq!(cookie_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            cookie_date("Sat, 29 Feb 2020 00:00:00 GMT"),
            Some(1_582_934_400)
        );
        for bad in [
            "",
            "tomorrow",
            "Wed, 21 Oct 2015 GMT",
            "Fri, 30 Feb 2024 00:00:00 GMT",
            "Wed, 21 Oct 1600 07:28:00 GMT",
            "Wed, 21 Oct 2015 24:00:00 GMT",
            "Wed, 32 Oct 2015 07:28:00 GMT",
            "Wed, 21 Foo 2015 07:28:00 GMT",
            "Wed, 21 Oct 2015 7a:28:00 GMT",
        ] {
            assert_eq!(cookie_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_expired_cookie_is_a_deletion_and_max_age_wins_over_expires() {
        let now = unix_seconds(2026, 12, 21, 12, 0, 0);
        let past = "Thu, 01 Jan 2015 00:00:00 GMT";
        let future = "Fri, 01 Jan 2100 00:00:00 GMT";
        let delete = |v: &str| parse_set_cookie(v, now).unwrap().delete;
        assert!(delete(&format!("a=1; Expires={past}")));
        assert!(!delete(&format!("a=1; Expires={future}")));
        assert!(!delete(&format!("a=1; Max-Age=60; Expires={past}")));
        assert!(delete(&format!("a=1; Expires={future}; Max-Age=0")));
        assert!(delete("a=1; Max-Age=-1"));
        assert!(!delete("a=1; Max-Age=99999999999999999999999"));
        // Not a valid Max-Age or date: ignored, so the cookie stays.
        assert!(!delete("a=1; Max-Age=+5; Expires=soon"));
        assert!(!delete("a=1"));
    }

    #[test]
    fn a_cookie_the_redirect_expires_is_not_sent_on_the_next_hop() {
        let now = unix_seconds(2026, 12, 21, 12, 0, 0);
        let response = "HTTP/1.1 302 Found\r\nLocation: /home\r\n\
                        Set-Cookie: a=gone; Expires=Thu, 01 Jan 2015 00:00:00 GMT\r\n\
                        Set-Cookie: fresh=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT\r\n\r\n";
        let d = detail(POST, None, 302, response);
        let t = text(&next_hop_at(&d, true, now).unwrap().unwrap());
        assert!(t.contains("Cookie: fresh=1\r\n"), "{t}");
        assert!(!t.contains("a=1") && !t.contains("a=gone"), "{t}");
    }

    #[test]
    fn not_a_redirect_and_unusable_redirects_are_told_apart() {
        let ok = detail(POST, None, 200, "HTTP/1.1 200 OK\r\n\r\n");
        assert!(next_hop(&ok, false).unwrap().is_none());
        let none = detail(POST, None, 302, "HTTP/1.1 302 Found\r\n\r\n");
        assert!(next_hop(&none, false).unwrap().is_none());
        let two = detail(
            POST,
            None,
            302,
            "HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
        );
        assert!(
            next_hop(&two, false)
                .unwrap_err()
                .contains("two different Location")
        );
        let bad = detail(
            POST,
            None,
            302,
            "HTTP/1.1 302 Found\r\nLocation: ftp://x/\r\n\r\n",
        );
        assert!(next_hop(&bad, false).unwrap_err().contains("cannot use"));
        let mut cut = detail(
            POST,
            Some("u"),
            307,
            "HTTP/1.1 307 T\r\nLocation: /a\r\n\r\n",
        );
        if let Some(body) = cut.request_body.as_mut() {
            body.truncated = true;
        }
        assert!(
            next_hop(&cut, false)
                .unwrap_err()
                .contains("only the start")
        );
    }

    #[test]
    fn http2_stays_http2_over_https_and_drops_to_http1_for_http() {
        let mut d = detail(
            "GET /a HTTP/2\nhost: app.test\n\n",
            None,
            302,
            "HTTP/2 302\nlocation: /b\n\n",
        );
        d.entry.http_version = "HTTP/2".to_owned();
        let hop = next_hop(&d, false).unwrap().unwrap();
        assert_eq!(hop.request.protocol, RepeaterProtocol::Http2);
        assert_eq!(text(&hop), "GET /b HTTP/2\nhost: app.test\n\n");
        let mut d2 = d.clone();
        d2.response_head = Some(b"HTTP/2 302\nlocation: http://app.test/c\n\n".to_vec());
        let hop = next_hop(&d2, false).unwrap().unwrap();
        assert_eq!(hop.request.protocol, RepeaterProtocol::Http1);
        assert_eq!(text(&hop), "GET /c HTTP/1.1\nhost: app.test\n\n");
    }
}
