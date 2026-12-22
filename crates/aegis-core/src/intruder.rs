// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Running an Intruder attack through the engine. The plan is built and
//! checked in `aegis-proxy`; here each request is sent through Repeater's
//! path, so the scope gate applies and every request is recorded in history
//! as Intruder. An attack can be cancelled; what was sent stays in history.

use aegis_model::{
    AegisError, ErrorCode, IntruderAttack, IntruderConfig, IntruderGrep, IntruderReport,
    IntruderRow, PayloadRule, PayloadSet, PayloadSource,
};
use aegis_proxy::repeater::{RepeaterError, RepeaterProtocol, RepeaterRequest};
use aegis_proxy::{
    AttackType, Grep, GrepSpec, IntruderError, IntruderPlan, PayloadRule as ProxyRule,
    PayloadSource as ProxySource, SetSpec,
};

use crate::capture::StoreRecorder;
use crate::session::SessionTool;
use crate::{Aegis, Result, error};

/// Requests one attack sends in a single run. A larger plan is truncated to
/// this; the operator narrows the payload set to send the rest.
pub(crate) const MAX_RUN_REQUESTS: u64 = 5_000;

fn plan_error(e: IntruderError) -> AegisError {
    error(ErrorCode::InvalidInput, e.0)
}

fn attack_of(a: IntruderAttack) -> AttackType {
    match a {
        IntruderAttack::Sniper => AttackType::Sniper,
        IntruderAttack::BatteringRam => AttackType::BatteringRam,
        IntruderAttack::Pitchfork => AttackType::Pitchfork,
        IntruderAttack::ClusterBomb => AttackType::ClusterBomb,
    }
}

fn source_of(s: &PayloadSource) -> ProxySource {
    match s {
        PayloadSource::List { items } => ProxySource::List(items.clone()),
        PayloadSource::Numbers {
            from,
            to,
            step,
            hex,
            min_digits,
        } => ProxySource::Numbers {
            from: *from,
            to: *to,
            step: *step,
            hex: *hex,
            min_digits: *min_digits,
        },
        PayloadSource::Null { count } => ProxySource::Null(*count),
    }
}

fn rule_of(r: &PayloadRule) -> ProxyRule {
    match r {
        PayloadRule::Prefix { text } => ProxyRule::Prefix(text.clone()),
        PayloadRule::Suffix { text } => ProxyRule::Suffix(text.clone()),
        PayloadRule::Replace {
            pattern,
            replacement,
        } => ProxyRule::Replace {
            pattern: pattern.clone(),
            replacement: replacement.clone(),
        },
        PayloadRule::UrlEncodeAll => ProxyRule::UrlEncodeAll,
        PayloadRule::UrlDecode => ProxyRule::UrlDecode,
        PayloadRule::Base64Encode => ProxyRule::Base64Encode,
        PayloadRule::Base64Decode => ProxyRule::Base64Decode,
        PayloadRule::HtmlEncode => ProxyRule::HtmlEncode,
        PayloadRule::Lowercase => ProxyRule::Lowercase,
        PayloadRule::Uppercase => ProxyRule::Uppercase,
        PayloadRule::Sha256Hex => ProxyRule::Sha256Hex,
        PayloadRule::Reverse => ProxyRule::Reverse,
    }
}

fn set_of(s: &PayloadSet) -> SetSpec {
    SetSpec {
        source: source_of(&s.source),
        rules: s.rules.iter().map(rule_of).collect(),
        url_encode: s.url_encode,
    }
}

fn grep_spec(g: &IntruderGrep) -> GrepSpec {
    GrepSpec {
        matches: g.matches.clone(),
        match_case: g.match_case,
        extracts: g.extracts.clone(),
        payloads: g.reflected,
    }
}

fn build_plan(cfg: &IntruderConfig) -> Result<IntruderPlan> {
    let sets: Vec<SetSpec> = cfg.sets.iter().map(set_of).collect();
    IntruderPlan::new(&cfg.template, attack_of(cfg.attack), &sets).map_err(plan_error)
}

/// A response written for grep: the head as received, then the body with its
/// content coding removed where it can be.
fn grep_text(text: &[u8]) -> String {
    let split = text
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
        .or_else(|| text.windows(2).position(|w| w == b"\n\n").map(|i| i + 2));
    let Some(at) = split else {
        return String::from_utf8_lossy(text).into_owned();
    };
    let (head, body) = text.split_at(at);
    let encoding = head
        .split(|&b| b == b'\n')
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let colon = line.iter().position(|&b| b == b':')?;
            line[..colon]
                .eq_ignore_ascii_case(b"content-encoding")
                .then(|| line[colon + 1..].trim_ascii().to_vec())
        })
        .next_back();
    let decoded = aegis_http::decode_content(encoding.as_deref(), body, 4 * 1024 * 1024)
        .ok()
        .flatten();
    let mut out = String::from_utf8_lossy(head).into_owned();
    out.push_str(&String::from_utf8_lossy(decoded.as_deref().unwrap_or(body)));
    out
}

impl Aegis {
    /// Checks the attack and counts its requests, sending nothing.
    pub fn intruder_preview(&self, cfg: &IntruderConfig) -> Result<IntruderReport> {
        let plan = build_plan(cfg)?;
        Grep::new(&grep_spec(&cfg.grep)).map_err(plan_error)?;
        Ok(IntruderReport {
            total: plan.total().min(MAX_RUN_REQUESTS),
            positions: u32::try_from(plan.positions()).unwrap_or(u32::MAX),
            match_terms: cfg.grep.matches.clone(),
            extract_terms: cfg.grep.extracts.clone(),
            rows: Vec::new(),
            truncated: plan.total() > MAX_RUN_REQUESTS,
        })
    }

    /// Cancels this project's running attack, if any. What was already sent
    /// stays in history.
    pub fn intruder_cancel(&self, id: &aegis_model::ProjectId) {
        if let Ok(inner) = self.inner() {
            inner.intruder_runs.cancel(id);
        }
    }

    /// Runs the attack, sending each request through the scope gate and
    /// recording it as Intruder. Returns a row per request sent.
    pub async fn intruder_run(
        &self,
        id: &aegis_model::ProjectId,
        cfg: IntruderConfig,
    ) -> Result<IntruderReport> {
        let result = self.intruder_run_inner(id, cfg).await;
        self.audited("intruder_run", Some(id), result)
    }

    async fn intruder_run_inner(
        &self,
        id: &aegis_model::ProjectId,
        cfg: IntruderConfig,
    ) -> Result<IntruderReport> {
        if cfg.host.trim().is_empty() {
            return Err(error(ErrorCode::InvalidInput, "the target host is empty"));
        }
        let plan = build_plan(&cfg)?;
        let grep = Grep::new(&grep_spec(&cfg.grep)).map_err(plan_error)?;
        let inner = self.inner()?.clone();
        let _ = inner
            .egress
            .as_ref()
            .map_err(|reason| error(ErrorCode::Network, reason))?;
        let db = self.db(id)?;
        let recorder = StoreRecorder::new(db, inner.record_slots.clone());
        let protocol = if cfg.http2 {
            RepeaterProtocol::Http2
        } else {
            RepeaterProtocol::Http1
        };
        let total = plan.total().min(MAX_RUN_REQUESTS);

        let run = inner.intruder_runs.begin(id, ());
        let cancel = run.cancel();

        let payload_cookies = marked_cookies(&cfg.template);
        let mut rows = Vec::new();
        for n in 0..total {
            if cancel.is_cancelled() {
                break;
            }
            let Some(generated) = plan.request(n) else {
                break;
            };
            let note = match generated.position {
                Some(p) => format!(
                    "Intruder {} #{}, position {p}",
                    attack_word(cfg.attack),
                    n + 1
                ),
                None => format!("Intruder {} #{}", attack_word(cfg.attack), n + 1),
            };
            let request = RepeaterRequest {
                scheme: cfg.scheme,
                host: cfg.host.clone(),
                port: cfg.port,
                protocol,
                request: generated.request.into_bytes(),
                update_length: cfg.update_length,
                note: Some(note),
            };
            let mut row = IntruderRow {
                index: n + 1,
                payloads: generated.payloads,
                position: generated.position,
                exchange_id: None,
                status: None,
                body_size: None,
                duration_ms: None,
                matches: vec![false; cfg.grep.matches.len()],
                extracts: vec![None; cfg.grep.extracts.len()],
                reflected: false,
                error: None,
            };
            match self
                .send_with_session(
                    id,
                    SessionTool::Intruder,
                    &recorder,
                    request,
                    &payload_cookies,
                    cancel,
                )
                .await
            {
                Ok(sent) => {
                    row.exchange_id = Some(sent.exchange_id);
                    row.duration_ms = Some(sent.duration_ms);
                    match sent.response {
                        Ok(got) => {
                            row.status = Some(got.status);
                            row.body_size = Some(got.body_size);
                            let found = grep.scan(&grep_text(&got.text), &generated.placed);
                            row.matches = found.matches;
                            row.extracts = found.extracts;
                            row.reflected = found.reflected;
                            row.error = got.incomplete;
                        }
                        Err(reason) => row.error = Some(reason),
                    }
                }
                Err(RepeaterError::Cancelled) => break,
                Err(e) => row.error = Some(e.to_string()),
            }
            rows.push(row);
        }

        drop(run);

        Ok(IntruderReport {
            total,
            positions: u32::try_from(plan.positions()).unwrap_or(u32::MAX),
            match_terms: cfg.grep.matches,
            extract_terms: cfg.grep.extracts,
            rows,
            truncated: plan.total() > MAX_RUN_REQUESTS,
        })
    }
}

/// The cookies of a template that hold a payload position, by name.
fn marked_cookies(template: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut inside = false;
    for line in template.lines().skip(1).take_while(|l| !l.is_empty()) {
        let cookies = line
            .split_once(':')
            .filter(|(name, _)| name.trim().eq_ignore_ascii_case("cookie"));
        for item in cookies.map_or(line, |(_, value)| value).split(';') {
            let marks = item.matches(aegis_proxy::MARKER).count();
            if cookies.is_some() && (inside || marks > 0) {
                let name = item.split('=').next().unwrap_or_default();
                names.push(name.replace(aegis_proxy::MARKER, "").trim().to_owned());
            }
            inside ^= marks % 2 == 1;
        }
    }
    names
}

fn attack_word(a: IntruderAttack) -> &'static str {
    match a {
        IntruderAttack::Sniper => "sniper",
        IntruderAttack::BatteringRam => "battering ram",
        IntruderAttack::Pitchfork => "pitchfork",
        IntruderAttack::ClusterBomb => "cluster bomb",
    }
}
