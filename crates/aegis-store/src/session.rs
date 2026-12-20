// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Persistence for B2 session handling: cookie jar, login macros, and session
//! handling rules inside a single project's database.

use aegis_model::{
    MacroExtractSource, MacroExtractor, RepeaterVersion, Scheme, SessionCookie, SessionMacro,
    SessionMacroStep, SessionRule, SessionValidityCheck,
};
use rusqlite::{OptionalExtension, TransactionBehavior};

use crate::{
    ProjectDb,
    db::now_millis,
    error::{StoreError, map_sqlite_err},
    valid_variable_name,
};

pub const MAX_COOKIES: usize = 2_000;
pub const MAX_MACROS: usize = 50;
pub const MAX_MACRO_STEPS: usize = 10;
pub const MAX_STEP_EXTRACTORS: usize = 20;
pub const MAX_SESSION_RULES: usize = 50;

const MAX_COOKIE_VALUE_BYTES: usize = 16 * 1024;
const MAX_STEP_REQUEST_BYTES: usize = 256 * 1024;
const MAX_PATTERN_CHARS: usize = 1024;

fn validate_label(name: &str, what: &str) -> Result<String, String> {
    let trimmed = name.trim().to_owned();
    if trimmed.is_empty() {
        return Err(format!("{what} needs a name"));
    }
    if trimmed.chars().count() > 64 {
        return Err(format!("{what} name can be at most 64 characters"));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(format!("{what} name cannot contain control characters"));
    }
    Ok(trimmed)
}

fn scheme_str(s: Scheme) -> &'static str {
    match s {
        Scheme::Http => "http",
        Scheme::Https => "https",
    }
}

fn parse_scheme(s: &str) -> Result<Scheme, StoreError> {
    match s {
        "http" => Ok(Scheme::Http),
        "https" => Ok(Scheme::Https),
        _ => Err(StoreError::Corrupt),
    }
}

fn protocol_str(p: RepeaterVersion) -> &'static str {
    match p {
        RepeaterVersion::Http1 => "http1",
        RepeaterVersion::Http2 => "http2",
    }
}

fn parse_protocol(s: &str) -> Result<RepeaterVersion, StoreError> {
    match s {
        "http1" => Ok(RepeaterVersion::Http1),
        "http2" => Ok(RepeaterVersion::Http2),
        _ => Err(StoreError::Corrupt),
    }
}

fn extract_source_str(s: MacroExtractSource) -> &'static str {
    match s {
        MacroExtractSource::Header => "header",
        MacroExtractSource::BodyRegex => "body_regex",
        MacroExtractSource::InputField => "input_field",
    }
}

fn parse_extract_source(s: &str) -> Result<MacroExtractSource, StoreError> {
    match s {
        "header" => Ok(MacroExtractSource::Header),
        "body_regex" => Ok(MacroExtractSource::BodyRegex),
        "input_field" => Ok(MacroExtractSource::InputField),
        _ => Err(StoreError::Corrupt),
    }
}

pub fn normalize_cookie(mut cookie: SessionCookie) -> Result<SessionCookie, &'static str> {
    cookie.domain = cookie
        .domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if cookie.domain.is_empty()
        || cookie.domain == "."
        || cookie.domain.starts_with("..")
        || cookie.domain.contains("..")
        || cookie.domain.len() > 255
        || cookie.domain.chars().any(char::is_control)
        || cookie.domain.chars().any(char::is_whitespace)
        || cookie.domain.contains(['/', '\\', '*'])
    {
        return Err("cookie domain is not valid");
    }
    if cookie.path.trim().is_empty() {
        cookie.path = "/".to_owned();
    } else {
        cookie.path = cookie.path.trim().to_owned();
    }
    if !cookie.path.starts_with('/')
        || cookie.path.len() > 1024
        || cookie.path.chars().any(char::is_control)
    {
        return Err("cookie path must start with /");
    }
    cookie.name = cookie.name.trim().to_owned();
    if cookie.name.is_empty()
        || cookie.name.len() > 256
        || cookie
            .name
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b";,=".contains(&b))
    {
        return Err("cookie name is not valid");
    }
    if cookie.value.len() > MAX_COOKIE_VALUE_BYTES || cookie.value.contains(['\r', '\n', '\0']) {
        return Err("cookie value is too large or contains line breaks");
    }
    Ok(cookie)
}

pub fn normalize_macro(mut m: SessionMacro) -> Result<SessionMacro, String> {
    m.name = validate_label(&m.name, "a macro")?;
    if m.steps.is_empty() {
        return Err("a macro needs at least one step".to_owned());
    }
    if m.steps.len() > MAX_MACRO_STEPS {
        return Err(format!("a macro can have at most {MAX_MACRO_STEPS} steps"));
    }
    for (idx, step) in m.steps.iter_mut().enumerate() {
        step.host = step.host.trim().to_owned();
        if step.host.is_empty() || step.host.len() > 255 || step.port == 0 {
            return Err(format!("step {} needs a host and port", idx + 1));
        }
        if step.request.trim().is_empty() || step.request.len() > MAX_STEP_REQUEST_BYTES {
            return Err(format!("step {} request is empty or over 256 KiB", idx + 1));
        }
        if step.extractors.len() > MAX_STEP_EXTRACTORS {
            return Err(format!(
                "step {} can have at most {MAX_STEP_EXTRACTORS} extractors",
                idx + 1
            ));
        }
        for ex in &mut step.extractors {
            ex.name = ex.name.trim().to_owned();
            if !valid_variable_name(&ex.name) {
                return Err(format!(
                    "extractor variable name '{}' is not valid",
                    ex.name
                ));
            }
            if ex.pattern.is_empty() || ex.pattern.chars().count() > MAX_PATTERN_CHARS {
                return Err(format!(
                    "extractor '{}' needs a pattern up to {MAX_PATTERN_CHARS} characters",
                    ex.name
                ));
            }
        }
    }
    Ok(m)
}

pub fn normalize_rule(mut rule: SessionRule) -> Result<SessionRule, String> {
    rule.name = validate_label(&rule.name, "a session rule")?;
    rule.host_pattern = rule
        .host_pattern
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if rule.host_pattern == "."
        || rule.host_pattern.starts_with("..")
        || rule.host_pattern.contains("..")
        || rule.host_pattern.len() > 255
        || rule.host_pattern.chars().any(char::is_control)
        || rule.host_pattern.chars().any(char::is_whitespace)
        || rule.host_pattern.contains(['/', '\\', '*'])
    {
        return Err("host pattern is not valid".to_owned());
    }
    if rule.refresh_before_send && rule.macro_id.is_none() {
        return Err("refresh-before-send requires selecting a login macro".to_owned());
    }
    if let Some(v) = &mut rule.validity {
        if v.status_codes.len() > 16 {
            return Err("too many validity status codes".to_owned());
        }
        for &code in &v.status_codes {
            if !(100..=599).contains(&code) {
                return Err(format!("invalid HTTP status code {code}"));
            }
        }
        v.redirect_contains = v
            .redirect_contains
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        v.body_contains = v
            .body_contains
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        if v.redirect_contains
            .as_deref()
            .is_some_and(|s| s.chars().count() > MAX_PATTERN_CHARS)
            || v.body_contains
                .as_deref()
                .is_some_and(|s| s.chars().count() > MAX_PATTERN_CHARS)
        {
            return Err("validity pattern is too long".to_owned());
        }
        if v.status_codes.is_empty() && v.redirect_contains.is_none() && v.body_contains.is_none() {
            rule.validity = None;
        }
    }
    Ok(rule)
}

fn encode_statuses(codes: &[u16]) -> String {
    codes
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn decode_statuses(text: &str) -> Result<Vec<u16>, StoreError> {
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in text.split(',') {
        let code: u16 = part.parse().map_err(|_| StoreError::Corrupt)?;
        if !(100..=599).contains(&code) {
            return Err(StoreError::Corrupt);
        }
        out.push(code);
    }
    Ok(out)
}

impl ProjectDb {
    /// All non-expired cookies (plus session cookies where `expires_at` is
    /// `None`) stored for this project, ordered by domain, path, name.
    pub fn session_cookies(&self) -> Result<Vec<SessionCookie>, StoreError> {
        let now = now_millis()?;
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT id, domain, path, name, value, secure, http_only, expires_at, updated_at
                 FROM cookie_jar
                 WHERE expires_at IS NULL OR expires_at > ?1
                 ORDER BY domain, path, name, id",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([now], |r| {
                Ok(SessionCookie {
                    id: r.get(0)?,
                    domain: r.get(1)?,
                    path: r.get(2)?,
                    name: r.get(3)?,
                    value: r.get(4)?,
                    secure: r.get::<_, i64>(5)? == 1,
                    http_only: r.get::<_, i64>(6)? == 1,
                    expires_at: r.get(7)?,
                    updated_at: r.get(8)?,
                })
            })
            .map_err(map_sqlite_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_sqlite_err)
    }

    /// Inserts or updates a cookie by `(domain, path, name)`. If `expires_at`
    /// is in the past (`<= now_millis()`), any matching cookie is deleted.
    pub fn upsert_session_cookie(&self, cookie: SessionCookie) -> Result<(), StoreError> {
        let mut cookie = normalize_cookie(cookie).map_err(|_| StoreError::InvalidInput)?;
        let now = now_millis()?;
        cookie.updated_at = now;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        if cookie.expires_at.is_some_and(|exp| exp <= now) {
            tx.execute(
                "DELETE FROM cookie_jar WHERE domain = ?1 AND path = ?2 AND name = ?3",
                rusqlite::params![cookie.domain, cookie.path, cookie.name],
            )
            .map_err(map_sqlite_err)?;
            return tx.commit().map_err(map_sqlite_err);
        }
        let existing: Option<i64> = tx
            .query_row(
                "SELECT id FROM cookie_jar WHERE domain = ?1 AND path = ?2 AND name = ?3",
                rusqlite::params![cookie.domain, cookie.path, cookie.name],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        if let Some(id) = existing {
            tx.execute(
                "UPDATE cookie_jar SET value = ?1, secure = ?2, http_only = ?3, expires_at = ?4, updated_at = ?5 WHERE id = ?6",
                rusqlite::params![
                    cookie.value,
                    i64::from(cookie.secure),
                    i64::from(cookie.http_only),
                    cookie.expires_at,
                    cookie.updated_at,
                    id,
                ],
            )
            .map_err(map_sqlite_err)?;
        } else {
            let mut count: i64 = tx
                .query_row("SELECT COUNT(*) FROM cookie_jar", [], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_COOKIES {
                tx.execute(
                    "DELETE FROM cookie_jar WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                    [now],
                )
                .map_err(map_sqlite_err)?;
                count = tx
                    .query_row("SELECT COUNT(*) FROM cookie_jar", [], |r| r.get(0))
                    .map_err(map_sqlite_err)?;
            }
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_COOKIES {
                return Err(StoreError::InvalidInput);
            }
            tx.execute(
                "INSERT INTO cookie_jar (domain, path, name, value, secure, http_only, expires_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    cookie.domain,
                    cookie.path,
                    cookie.name,
                    cookie.value,
                    i64::from(cookie.secure),
                    i64::from(cookie.http_only),
                    cookie.expires_at,
                    cookie.updated_at,
                ],
            )
            .map_err(map_sqlite_err)?;
        }
        tx.commit().map_err(map_sqlite_err)
    }

    pub fn delete_session_cookie(&self, cookie_id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let affected = writer
            .execute("DELETE FROM cookie_jar WHERE id = ?1", [cookie_id])
            .map_err(map_sqlite_err)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn clear_session_cookies(&self) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        writer
            .execute("DELETE FROM cookie_jar", [])
            .map_err(map_sqlite_err)?;
        Ok(())
    }

    pub fn session_macros(&self) -> Result<Vec<SessionMacro>, StoreError> {
        let reader = self.lock_reader()?;
        let mut macros = {
            let mut stmt = reader
                .prepare_cached("SELECT id, name FROM session_macro ORDER BY name, id")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(SessionMacro {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        steps: Vec::new(),
                    })
                })
                .map_err(map_sqlite_err)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?
        };
        let mut step_stmt = reader
            .prepare_cached(
                "SELECT position, scheme, host, port, protocol, request
                 FROM session_macro_step WHERE macro_id = ?1 ORDER BY position",
            )
            .map_err(map_sqlite_err)?;
        let mut ext_stmt = reader
            .prepare_cached(
                "SELECT name, source, pattern
                 FROM session_macro_extractor
                 WHERE macro_id = ?1 AND step_position = ?2 ORDER BY position",
            )
            .map_err(map_sqlite_err)?;
        for m in &mut macros {
            let step_rows = step_stmt
                .query_map([m.id], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, u16>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                })
                .map_err(map_sqlite_err)?;
            for item in step_rows {
                let (pos, scheme, host, port, protocol, request) = item.map_err(map_sqlite_err)?;
                let ext_rows = ext_stmt
                    .query_map(rusqlite::params![m.id, pos], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    })
                    .map_err(map_sqlite_err)?;
                let mut extractors = Vec::new();
                for er in ext_rows {
                    let (name, source, pattern) = er.map_err(map_sqlite_err)?;
                    extractors.push(MacroExtractor {
                        name,
                        source: parse_extract_source(&source)?,
                        pattern,
                    });
                }
                m.steps.push(SessionMacroStep {
                    scheme: parse_scheme(&scheme)?,
                    host,
                    port,
                    protocol: parse_protocol(&protocol)?,
                    request,
                    extractors,
                });
            }
        }
        Ok(macros)
    }

    pub fn save_session_macro(&self, item: SessionMacro) -> Result<i64, StoreError> {
        let item = normalize_macro(item).map_err(|_| StoreError::InvalidInput)?;
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let id = if item.id == 0 {
            let count: i64 = tx
                .query_row("SELECT COUNT(*) FROM session_macro", [], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_MACROS {
                return Err(StoreError::InvalidInput);
            }
            tx.execute("INSERT INTO session_macro (name) VALUES (?1)", [&item.name])
                .map_err(map_sqlite_err)?;
            tx.last_insert_rowid()
        } else {
            let updated = tx
                .execute(
                    "UPDATE session_macro SET name = ?1 WHERE id = ?2",
                    rusqlite::params![item.name, item.id],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            tx.execute(
                "DELETE FROM session_macro_step WHERE macro_id = ?1",
                [item.id],
            )
            .map_err(map_sqlite_err)?;
            item.id
        };
        {
            let mut insert_step = tx
                .prepare_cached(
                    "INSERT INTO session_macro_step (macro_id, position, scheme, host, port, protocol, request)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                )
                .map_err(map_sqlite_err)?;
            let mut insert_ext = tx
                .prepare_cached(
                    "INSERT INTO session_macro_extractor (macro_id, step_position, position, name, source, pattern)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(map_sqlite_err)?;
            for (s_pos, step) in item.steps.iter().enumerate() {
                let s_pos_i64 = i64::try_from(s_pos).unwrap_or(i64::MAX);
                insert_step
                    .execute(rusqlite::params![
                        id,
                        s_pos_i64,
                        scheme_str(step.scheme),
                        step.host,
                        step.port,
                        protocol_str(step.protocol),
                        step.request,
                    ])
                    .map_err(map_sqlite_err)?;
                for (e_pos, ex) in step.extractors.iter().enumerate() {
                    insert_ext
                        .execute(rusqlite::params![
                            id,
                            s_pos_i64,
                            i64::try_from(e_pos).unwrap_or(i64::MAX),
                            ex.name,
                            extract_source_str(ex.source),
                            ex.pattern,
                        ])
                        .map_err(map_sqlite_err)?;
                }
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(id)
    }

    pub fn delete_session_macro(&self, macro_id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let affected = writer
            .execute("DELETE FROM session_macro WHERE id = ?1", [macro_id])
            .map_err(map_sqlite_err)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub fn session_rules(&self) -> Result<Vec<SessionRule>, StoreError> {
        let reader = self.lock_reader()?;
        let mut stmt = reader
            .prepare_cached(
                "SELECT id, position, enabled, name, host_pattern,
                        apply_repeater, apply_scanner, apply_intruder, apply_crawler,
                        use_cookie_jar, macro_id, refresh_before_send,
                        validity_statuses, validity_redirect, validity_body
                 FROM session_rule ORDER BY position, id",
            )
            .map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i32>(1)?,
                    r.get::<_, i64>(2)? == 1,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)? == 1,
                    r.get::<_, i64>(6)? == 1,
                    r.get::<_, i64>(7)? == 1,
                    r.get::<_, i64>(8)? == 1,
                    r.get::<_, i64>(9)? == 1,
                    r.get::<_, Option<i64>>(10)?,
                    r.get::<_, i64>(11)? == 1,
                    r.get::<_, String>(12)?,
                    r.get::<_, Option<String>>(13)?,
                    r.get::<_, Option<String>>(14)?,
                ))
            })
            .map_err(map_sqlite_err)?;
        let mut out = Vec::new();
        for item in rows {
            let (
                id,
                position,
                enabled,
                name,
                host_pattern,
                apply_repeater,
                apply_scanner,
                apply_intruder,
                apply_crawler,
                use_cookie_jar,
                macro_id,
                refresh_before_send,
                statuses_raw,
                redirect_contains,
                body_contains,
            ) = item.map_err(map_sqlite_err)?;
            let status_codes = decode_statuses(&statuses_raw)?;
            let validity = (!status_codes.is_empty()
                || redirect_contains.is_some()
                || body_contains.is_some())
            .then_some(SessionValidityCheck {
                status_codes,
                redirect_contains,
                body_contains,
            });
            out.push(SessionRule {
                id,
                enabled,
                name,
                position,
                host_pattern,
                apply_repeater,
                apply_scanner,
                apply_intruder,
                apply_crawler,
                use_cookie_jar,
                macro_id,
                refresh_before_send,
                validity,
            });
        }
        Ok(out)
    }

    pub fn save_session_rule(&self, rule: SessionRule) -> Result<i64, StoreError> {
        let rule = normalize_rule(rule).map_err(|_| StoreError::InvalidInput)?;
        let (statuses, redirect, body) = match &rule.validity {
            Some(v) => (
                encode_statuses(&v.status_codes),
                v.redirect_contains.clone(),
                v.body_contains.clone(),
            ),
            None => (String::new(), None, None),
        };
        let mut writer = self.lock_writer()?;
        let tx = writer
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        if let Some(mid) = rule.macro_id {
            let exists: bool = tx
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM session_macro WHERE id = ?1)",
                    [mid],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            if !exists {
                return Err(StoreError::NotFound);
            }
        }
        let id = if rule.id == 0 {
            let count: i64 = tx
                .query_row("SELECT COUNT(*) FROM session_rule", [], |r| r.get(0))
                .map_err(map_sqlite_err)?;
            if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_SESSION_RULES {
                return Err(StoreError::InvalidInput);
            }
            tx.execute(
                "INSERT INTO session_rule
                    (position, enabled, name, host_pattern, apply_repeater, apply_scanner,
                     apply_intruder, apply_crawler, use_cookie_jar, macro_id, refresh_before_send,
                     validity_statuses, validity_redirect, validity_body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                rusqlite::params![
                    rule.position,
                    i64::from(rule.enabled),
                    rule.name,
                    rule.host_pattern,
                    i64::from(rule.apply_repeater),
                    i64::from(rule.apply_scanner),
                    i64::from(rule.apply_intruder),
                    i64::from(rule.apply_crawler),
                    i64::from(rule.use_cookie_jar),
                    rule.macro_id,
                    i64::from(rule.refresh_before_send),
                    statuses,
                    redirect,
                    body,
                ],
            )
            .map_err(map_sqlite_err)?;
            tx.last_insert_rowid()
        } else {
            let updated = tx
                .execute(
                    "UPDATE session_rule
                     SET position = ?1, enabled = ?2, name = ?3, host_pattern = ?4,
                         apply_repeater = ?5, apply_scanner = ?6, apply_intruder = ?7,
                         apply_crawler = ?8, use_cookie_jar = ?9, macro_id = ?10,
                         refresh_before_send = ?11, validity_statuses = ?12,
                         validity_redirect = ?13, validity_body = ?14
                     WHERE id = ?15",
                    rusqlite::params![
                        rule.position,
                        i64::from(rule.enabled),
                        rule.name,
                        rule.host_pattern,
                        i64::from(rule.apply_repeater),
                        i64::from(rule.apply_scanner),
                        i64::from(rule.apply_intruder),
                        i64::from(rule.apply_crawler),
                        i64::from(rule.use_cookie_jar),
                        rule.macro_id,
                        i64::from(rule.refresh_before_send),
                        statuses,
                        redirect,
                        body,
                        rule.id,
                    ],
                )
                .map_err(map_sqlite_err)?;
            if updated == 0 {
                return Err(StoreError::NotFound);
            }
            rule.id
        };
        tx.commit().map_err(map_sqlite_err)?;
        Ok(id)
    }

    pub fn delete_session_rule(&self, rule_id: i64) -> Result<(), StoreError> {
        let writer = self.lock_writer()?;
        let affected = writer
            .execute("DELETE FROM session_rule WHERE id = ?1", [rule_id])
            .map_err(map_sqlite_err)?;
        if affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }
}
