// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Scan reports. Turns the findings a project holds, with a summary of the
//! hosts covered, into a self-contained HTML page or an XML document for
//! archiving or sharing. The rendering is pure, so it is tested without a
//! store; everything it prints is escaped for its format.

use std::fmt::Write as _;

use aegis_model::{
    ErrorCode, ProjectId, ScanConfidence, ScanIssue, ScanOccurrence, ScanPointKind, ScanSeverity,
    Scheme,
};

use crate::live::blocking;
use crate::{Aegis, Result, error, from_store};

/// One host the report covers, with how many endpoints and findings it has.
pub(crate) struct ReportHost {
    pub label: String,
    pub endpoints: usize,
    pub findings: usize,
}

/// Everything a report needs, gathered before rendering.
pub(crate) struct ReportData {
    pub project: String,
    pub generated_ms: i64,
    pub hosts: Vec<ReportHost>,
    pub findings: Vec<ReportIssue>,
}

/// One logical issue with every kept sighting of it.
pub(crate) struct ReportIssue {
    pub issue: ScanIssue,
    pub occurrences: Vec<ScanOccurrence>,
}

/// Most occurrence rows a report lists under one issue; the rest are counted.
const REPORT_OCCURRENCES: usize = 100;

/// Text from a target or the store as it is printed: control, bidi and
/// zero-width characters become visible `\u{…}` escapes before the format's
/// own escaping, so a report cannot be made to read differently from what
/// was recorded.
fn shown(s: &str) -> String {
    crate::oob::visible(s)
}

/// Where an issue is, as printed: the origin, and the path or, for an
/// origin-wide issue, a note that it covers every page.
fn issue_origin(f: &ScanIssue) -> String {
    match (f.scheme, f.port) {
        (Some(scheme), Some(port)) => host_label(scheme, &f.host, port),
        _ => f.host.clone(),
    }
}

fn point_text(f: &ScanIssue) -> Option<String> {
    f.point.as_ref().map(|p| {
        let what = match p.kind {
            ScanPointKind::Param => "parameter",
            ScanPointKind::Header => "header",
            ScanPointKind::Cookie => "cookie",
            ScanPointKind::Json => "JSON value",
            ScanPointKind::PathSegment => "path segment",
            ScanPointKind::Xml => "XML value",
        };
        format!("{what} {}", p.name)
    })
}

/// "3 occurrences", with the ones past the store's cap counted too.
fn occurrence_count(f: &ScanIssue) -> String {
    let total = u64::from(f.occurrences) + u64::from(f.occurrences_dropped);
    let noun = if total == 1 {
        "occurrence"
    } else {
        "occurrences"
    };
    if f.occurrences_dropped > 0 {
        format!(
            "{total} {noun} ({} kept, {} counted after the limit)",
            f.occurrences, f.occurrences_dropped
        )
    } else {
        format!("{total} {noun}")
    }
}

fn severity_word(s: ScanSeverity) -> &'static str {
    match s {
        ScanSeverity::High => "High",
        ScanSeverity::Medium => "Medium",
        ScanSeverity::Low => "Low",
        ScanSeverity::Info => "Info",
    }
}

fn confidence_word(c: ScanConfidence) -> &'static str {
    match c {
        ScanConfidence::Certain => "Certain",
        ScanConfidence::Firm => "Firm",
        ScanConfidence::Tentative => "Tentative",
    }
}

/// Said of an open issue that the last scan did not see again, when no answer
/// to its check proves that it is gone.
pub(crate) const UNPROVEN: &str =
    "The last scan can't show whether this is gone. Check it by hand, then mark it as fixed.";

/// Counts of each severity, worst first.
fn severity_counts(findings: &[ReportIssue]) -> [(ScanSeverity, usize); 4] {
    let order = [
        ScanSeverity::High,
        ScanSeverity::Medium,
        ScanSeverity::Low,
        ScanSeverity::Info,
    ];
    order.map(|s| (s, findings.iter().filter(|f| f.issue.severity == s).count()))
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn escape_xml(s: &str) -> String {
    // XML 1.0 forbids most control characters; drop them, escape the rest.
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(c),
            c if (c as u32) < 0x20 => {}
            c => out.push(c),
        }
    }
    out
}

/// Formats a unix-millisecond instant as `YYYY-MM-DD HH:MM:SS UTC`.
pub(crate) fn format_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (h, m, s) = (tod / 3600, (tod % 3600) / 60, tod % 60);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02} {h:02}:{m:02}:{s:02} UTC")
}

/// A host label like `https://lab.test` or `http://lab.test:8080` (the port is
/// shown only when it is not the scheme's default).
fn host_label(scheme: Scheme, host: &str, port: u16) -> String {
    let (name, default) = match scheme {
        Scheme::Https => ("https", 443),
        Scheme::Http => ("http", 80),
    };
    if port == default {
        format!("{name}://{host}")
    } else {
        format!("{name}://{host}:{port}")
    }
}

impl Aegis {
    /// Builds a scan report for the project as HTML or XML. `project` is the
    /// name to print; `format` is `"html"`, `"xml"` or `"burp-issues"`
    /// (Burp's issues XML, which defect trackers such as DefectDojo import).
    /// The Burp issues export leaves dismissed issues out unless
    /// `include_dismissed`, since that format cannot say an issue was
    /// dismissed; the HTML and XML reports list them, marked as dismissed.
    pub async fn scan_report(
        &self,
        id: &ProjectId,
        project: String,
        format: String,
        include_dismissed: bool,
    ) -> Result<String> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            let db = this.db(&owned)?;
            let issues = db.scan_findings().map_err(from_store)?;
            let mut findings = Vec::with_capacity(issues.len());
            for issue in issues {
                let occurrences = db.scan_occurrences(issue.id).map_err(from_store)?;
                findings.push(ReportIssue { issue, occurrences });
            }
            let (entries, _truncated) = db.site_map().map_err(from_store)?;

            // One host row per distinct scheme/host/port, in first-seen order.
            let mut hosts: Vec<ReportHost> = Vec::new();
            for e in &entries {
                let label = host_label(e.scheme, &e.host, e.port);
                match hosts.iter_mut().find(|h| h.label == label) {
                    Some(h) => h.endpoints += 1,
                    None => hosts.push(ReportHost {
                        label,
                        endpoints: 1,
                        findings: 0,
                    }),
                }
            }
            for h in &mut hosts {
                h.findings = findings
                    .iter()
                    .filter(|f| issue_on_host(&h.label, &f.issue))
                    .count();
            }

            let generated_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            let data = ReportData {
                project,
                generated_ms,
                hosts,
                findings,
            };
            match format.as_str() {
                "html" => Ok(render_html(&data)),
                "xml" => Ok(render_xml(&data)),
                "burp-issues" => {
                    let findings = data
                        .findings
                        .into_iter()
                        .filter(|f| include_dismissed || f.issue.dismissed_at.is_none())
                        .collect();
                    crate::interop::burp_issues_xml(&db, findings)
                }
                other => Err(error(
                    ErrorCode::InvalidInput,
                    format!("unknown report format: {other}"),
                )),
            }
        })
        .await;
        self.audited("scan_report", Some(id), result)
    }
}

/// Whether an issue is on the origin a host label like
/// `https://lab.test:8080` names. An issue whose origin is not known (kept
/// from before 0.12.0 without its exchange) is matched by host name.
fn issue_on_host(label: &str, f: &ScanIssue) -> bool {
    match (f.scheme, f.port) {
        (Some(scheme), Some(port)) => host_label(scheme, &f.host, port) == label,
        _ => {
            let after = label.split("://").nth(1).unwrap_or(label);
            let bare = after.split(':').next().unwrap_or(after);
            bare.eq_ignore_ascii_case(&f.host)
        }
    }
}

/// Renders the report as a self-contained HTML page.
pub(crate) fn render_html(data: &ReportData) -> String {
    let mut out = String::new();
    let counts = severity_counts(&data.findings);
    let project = escape_html(&data.project);
    out.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n");
    let _ = writeln!(out, "<title>Aegis scan report — {project}</title>");
    out.push_str(
        "<style>\
         :root{color-scheme:dark light}\
         body{font:15px/1.5 system-ui,sans-serif;margin:0;padding:2rem;background:#0f1115;color:#e6e6e6}\
         h1{font-size:1.5rem;margin:0 0 .25rem}h2{font-size:1.15rem;margin:2rem 0 .5rem;border-bottom:1px solid #333;padding-bottom:.25rem}\
         .sub{color:#9aa}\
         table{border-collapse:collapse;margin:.5rem 0;width:100%}\
         th,td{text-align:left;padding:.35rem .6rem;border-bottom:1px solid #222;vertical-align:top}\
         .pill{display:inline-block;padding:.05rem .5rem;border-radius:1rem;font-size:.8rem}\
         .high{background:#5a1d1d;color:#ffd4d4}.medium{background:#5a401d;color:#ffe9c4}\
         .low{background:#1d3a5a;color:#cfe4ff}.info{background:#333;color:#ddd}\
         .issue{border:1px solid #222;border-radius:.5rem;padding:1rem;margin:.75rem 0;background:#14171d}\
         .issue h3{margin:0 0 .25rem}\
         code,pre{font-family:ui-monospace,monospace}\
         pre{background:#0b0d11;border:1px solid #222;border-radius:.4rem;padding:.6rem;overflow:auto;white-space:pre-wrap;word-break:break-word}\
         .where{color:#9aa;font-size:.9rem}\
         </style></head><body>\n",
    );
    let _ = writeln!(out, "<h1>Aegis scan report</h1>");
    let _ = writeln!(
        out,
        "<p class=\"sub\">{project} · generated {}</p>",
        escape_html(&format_utc(data.generated_ms))
    );

    out.push_str("<h2>Summary</h2>\n<p>");
    for (sev, n) in counts {
        let _ = write!(
            out,
            "<span class=\"pill {}\">{} {}</span> ",
            severity_word(sev).to_ascii_lowercase(),
            severity_word(sev),
            n
        );
    }
    let total: u64 = data
        .findings
        .iter()
        .map(|f| u64::from(f.issue.occurrences) + u64::from(f.issue.occurrences_dropped))
        .sum();
    let _ = writeln!(
        out,
        "</p>\n<p class=\"sub\">{} issues, seen {} times in all.</p>",
        data.findings.len(),
        total
    );

    if !data.hosts.is_empty() {
        out.push_str("<h2>Hosts</h2>\n<table><thead><tr><th>Host</th><th>Endpoints</th><th>Findings</th></tr></thead><tbody>\n");
        for h in &data.hosts {
            let _ = writeln!(
                out,
                "<tr><td class=\"where\">{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(&h.label),
                h.endpoints,
                h.findings
            );
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Findings</h2>\n");
    if data.findings.is_empty() {
        out.push_str("<p class=\"sub\">No findings recorded.</p>\n");
    }
    for item in &data.findings {
        let f = &item.issue;
        out.push_str("<div class=\"issue\">\n");
        let _ = writeln!(out, "<h3>{}</h3>", escape_html(&shown(&f.title)));
        let _ = writeln!(
            out,
            "<p><span class=\"pill {}\">{}</span> <span class=\"sub\">{} confidence · {}</span></p>",
            severity_word(f.severity).to_ascii_lowercase(),
            severity_word(f.severity),
            confidence_word(f.confidence),
            escape_html(&occurrence_count(f))
        );
        if let Some(at) = f.dismissed_at {
            let _ = writeln!(
                out,
                "<p class=\"sub\">Dismissed by the tester {}.</p>",
                escape_html(&format_utc(at))
            );
        }
        if let Some(at) = f.fixed_at {
            let _ = writeln!(
                out,
                "<p class=\"sub\">Marked as fixed by the tester {}.</p>",
                escape_html(&format_utc(at))
            );
        }
        if let Some(at) = f.retest_clean_at {
            let _ = writeln!(
                out,
                "<p class=\"sub\">Not found in last scan ({}): an active scan sent this check to \
                 this place again and its answers showed it is gone.</p>",
                escape_html(&format_utc(at))
            );
        }
        if let Some(why) = &f.retest_note {
            let _ = writeln!(
                out,
                "<p class=\"sub\">Not re-tested by the last scan: {}.</p>",
                escape_html(why)
            );
        }
        if f.retest_unproven {
            let _ = writeln!(out, "<p class=\"sub\">{UNPROVEN}</p>");
        }
        let place = if f.path.is_empty() {
            format!("{} (every page)", issue_origin(f))
        } else {
            format!("{}{}", issue_origin(f), f.path)
        };
        let place = match point_text(f) {
            Some(point) => format!("{place} · {point}"),
            None => place,
        };
        let _ = writeln!(
            out,
            "<p class=\"where\">{}</p>",
            escape_html(&shown(&place))
        );
        let _ = writeln!(out, "<p>{}</p>", escape_html(&shown(&f.detail)));
        if let Some(ev) = &f.evidence {
            let _ = writeln!(
                out,
                "<p class=\"sub\">Evidence{}</p>\n<pre>{}</pre>",
                match f.evidence_exchange_id {
                    Some(probe) => format!(" in #{probe}"),
                    None if f.evidence_deleted => format!(", {PROBE_DELETED}"),
                    None => String::new(),
                },
                escape_html(&shown(ev))
            );
        }
        let _ = writeln!(
            out,
            "<p class=\"sub\">Remediation</p>\n<p>{}</p>",
            escape_html(&shown(&f.remediation))
        );
        if let Some(about) = aegis_proxy::issue_type(&f.kind) {
            let _ = writeln!(
                out,
                "<p class=\"sub\">About {}</p>\n<p>{}</p>\n<p>{}</p>",
                escape_html(about.name),
                escape_html(about.background),
                escape_html(about.remediation)
            );
            if let Some(cwe) = about.cwe {
                let _ = writeln!(
                    out,
                    "<p class=\"sub\">Reference: <a href=\"{}\">CWE-{cwe}</a></p>",
                    escape_html(&aegis_proxy::cwe_url(cwe))
                );
            }
        }
        if !item.occurrences.is_empty() {
            out.push_str("<p class=\"sub\">Occurrences</p>\n<table><thead><tr><th>Request</th><th>Exchange</th><th>Severity</th><th>Evidence</th></tr></thead><tbody>\n");
            for o in item.occurrences.iter().take(REPORT_OCCURRENCES) {
                let _ = writeln!(
                    out,
                    "<tr><td class=\"where\">{}</td><td>{}</td><td>{} · {}</td><td>{}</td></tr>",
                    escape_html(&shown(&crate::scan::mask_target(&o.target))),
                    exchange_cell(o),
                    severity_word(o.severity),
                    confidence_word(o.confidence),
                    escape_html(&shown(o.evidence.as_deref().unwrap_or("")))
                );
            }
            out.push_str("</tbody></table>\n");
            if item.occurrences.len() > REPORT_OCCURRENCES {
                let _ = writeln!(
                    out,
                    "<p class=\"sub\">{} more occurrences are kept in the project.</p>",
                    item.occurrences.len() - REPORT_OCCURRENCES
                );
            }
        }
        out.push_str("</div>\n");
    }

    out.push_str("</body></html>\n");
    out
}

/// Said where the probe that holds the evidence is no longer in history.
const PROBE_DELETED: &str = "whose exchange was deleted";

/// The exchanges of a sighting: the recorded one and, for what an active scan
/// found, the probe whose answer holds the evidence.
fn exchange_cell(o: &ScanOccurrence) -> String {
    let recorded = o
        .exchange_id
        .map_or_else(|| "deleted".to_owned(), |e| format!("#{e}"));
    match o.evidence_exchange_id {
        Some(probe) => format!("{recorded}, evidence in #{probe}"),
        None if o.evidence_deleted => format!("{recorded}, evidence deleted"),
        None => recorded,
    }
}

/// The attribute of an `evidence` element that names the probe holding it;
/// nothing where the evidence is in the recorded exchange.
fn evidence_attribute(probe: Option<i64>, deleted: bool) -> String {
    match probe {
        Some(probe) => format!(" exchange=\"{probe}\""),
        None if deleted => " exchange_deleted=\"true\"".to_owned(),
        None => String::new(),
    }
}

/// Renders the report as an XML document.
pub(crate) fn render_xml(data: &ReportData) -> String {
    let mut out = String::new();
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        out,
        "<aegis_report project=\"{}\" generated=\"{}\">",
        escape_xml(&data.project),
        escape_xml(&format_utc(data.generated_ms))
    );

    out.push_str("  <hosts>\n");
    for h in &data.hosts {
        let _ = writeln!(
            out,
            "    <host endpoints=\"{}\" findings=\"{}\">{}</host>",
            h.endpoints,
            h.findings,
            escape_xml(&h.label)
        );
    }
    out.push_str("  </hosts>\n");

    out.push_str("  <issues>\n");
    for item in &data.findings {
        let f = &item.issue;
        let x = |s: &str| escape_xml(&shown(s));
        let _ = writeln!(
            out,
            "    <issue occurrences=\"{}\" dropped=\"{}\">",
            f.occurrences, f.occurrences_dropped
        );
        let _ = writeln!(out, "      <name>{}</name>", x(&f.title));
        let _ = writeln!(out, "      <kind>{}</kind>", x(&f.kind));
        let _ = writeln!(
            out,
            "      <severity>{}</severity>",
            severity_word(f.severity)
        );
        let _ = writeln!(
            out,
            "      <confidence>{}</confidence>",
            confidence_word(f.confidence)
        );
        let _ = writeln!(out, "      <origin>{}</origin>", x(&issue_origin(f)));
        let _ = writeln!(out, "      <host>{}</host>", x(&f.host));
        let _ = writeln!(out, "      <path>{}</path>", x(&f.path));
        if let Some(p) = &f.point {
            let kind = match p.kind {
                ScanPointKind::Param => "param",
                ScanPointKind::Header => "header",
                ScanPointKind::Cookie => "cookie",
                ScanPointKind::Json => "json",
                ScanPointKind::PathSegment => "path_segment",
                ScanPointKind::Xml => "xml",
            };
            let _ = writeln!(out, "      <point kind=\"{kind}\">{}</point>", x(&p.name));
        }
        if let Some(at) = f.fixed_at {
            let _ = writeln!(
                out,
                "      <marked_as_fixed at=\"{}\"/>",
                escape_xml(&format_utc(at))
            );
        }
        if let Some(at) = f.retest_clean_at {
            let _ = writeln!(
                out,
                "      <not_found_in_last_scan at=\"{}\"/>",
                escape_xml(&format_utc(at))
            );
        }
        if let Some(why) = &f.retest_note {
            let _ = writeln!(
                out,
                "      <not_retested_by_last_scan>{}</not_retested_by_last_scan>",
                x(why)
            );
        }
        if f.retest_unproven {
            let _ = writeln!(
                out,
                "      <last_scan_cannot_show>{}</last_scan_cannot_show>",
                x(UNPROVEN)
            );
        }
        if let Some(at) = f.dismissed_at {
            let _ = writeln!(
                out,
                "      <dismissed at=\"{}\"/>",
                escape_xml(&format_utc(at))
            );
        }
        let _ = writeln!(out, "      <detail>{}</detail>", x(&f.detail));
        if let Some(ev) = &f.evidence {
            let from = evidence_attribute(f.evidence_exchange_id, f.evidence_deleted);
            let _ = writeln!(out, "      <evidence{from}>{}</evidence>", x(ev));
        }
        let _ = writeln!(
            out,
            "      <remediation>{}</remediation>",
            x(&f.remediation)
        );
        if let Some(about) = aegis_proxy::issue_type(&f.kind) {
            let _ = writeln!(
                out,
                "      <about name=\"{}\"{}>",
                escape_xml(about.name),
                about
                    .cwe
                    .map(|c| format!(" cwe=\"{c}\" cwe_url=\"{}\"", aegis_proxy::cwe_url(c)))
                    .unwrap_or_default()
            );
            let _ = writeln!(
                out,
                "        <background>{}</background>",
                escape_xml(about.background)
            );
            let _ = writeln!(
                out,
                "        <usual_remediation>{}</usual_remediation>",
                escape_xml(about.remediation)
            );
            out.push_str("      </about>\n");
        }
        out.push_str("      <occurrences>\n");
        for o in &item.occurrences {
            let exchange = o
                .exchange_id
                .map_or(String::new(), |e| format!(" exchange=\"{e}\""));
            let _ = writeln!(
                out,
                "        <occurrence{exchange} severity=\"{}\" confidence=\"{}\">",
                severity_word(o.severity),
                confidence_word(o.confidence)
            );
            let _ = writeln!(
                out,
                "          <request>{}</request>",
                x(&crate::scan::mask_target(&o.target))
            );
            if let Some(ev) = &o.evidence {
                let from = evidence_attribute(o.evidence_exchange_id, o.evidence_deleted);
                let _ = writeln!(out, "          <evidence{from}>{}</evidence>", x(ev));
            }
            out.push_str("        </occurrence>\n");
        }
        out.push_str("      </occurrences>\n");
        out.push_str("    </issue>\n");
    }
    out.push_str("  </issues>\n");
    out.push_str("</aegis_report>\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issue() -> ScanIssue {
        ScanIssue {
            id: 1,
            kind: "reflected-input".to_string(),
            severity: ScanSeverity::High,
            confidence: ScanConfidence::Firm,
            title: "Input reflected <into> HTML".to_string(),
            detail: "A value of `q` came back & unencoded".to_string(),
            remediation: "Encode output".to_string(),
            scheme: Some(Scheme::Https),
            host: "lab.test".to_string(),
            port: Some(443),
            path: "/search<x>".to_string(),
            point: Some(aegis_model::ScanPoint {
                kind: ScanPointKind::Param,
                name: "q".to_string(),
            }),
            exchange_id: Some(7),
            evidence: Some("you said \"'<>".to_string()),
            occurrences: 2,
            occurrences_dropped: 0,
            created_at: 0,
            last_seen_at: 0,
            retest_clean_at: None,
            retest_note: None,
            retest_unproven: false,
            fixed_at: None,
            dismissed_at: None,
            evidence_exchange_id: None,
            evidence_deleted: false,
        }
    }

    fn occurrence(target: &str, evidence: &str) -> ScanOccurrence {
        ScanOccurrence {
            id: 1,
            issue_id: 1,
            exchange_id: Some(7),
            target: target.to_string(),
            severity: ScanSeverity::High,
            confidence: ScanConfidence::Firm,
            detail: "d".to_string(),
            evidence: Some(evidence.to_string()),
            first_seen_at: 0,
            last_seen_at: 0,
            evidence_exchange_id: None,
            evidence_deleted: false,
        }
    }

    fn data() -> ReportData {
        ReportData {
            project: "A&B <lab>".to_string(),
            generated_ms: 1_765_000_000_000,
            hosts: vec![ReportHost {
                label: "https://lab.test".to_string(),
                endpoints: 3,
                findings: 1,
            }],
            findings: vec![ReportIssue {
                issue: issue(),
                occurrences: vec![
                    occurrence("/search<x>?q=1", "a"),
                    occurrence("/search<x>?q=2", "b\u{202e}gnp.exe\u{0}"),
                ],
            }],
        }
    }

    #[test]
    fn utc_formats_a_known_instant() {
        // 2021-01-01 00:00:00 UTC.
        assert_eq!(format_utc(1_609_459_200_000), "2021-01-01 00:00:00 UTC");
    }

    #[test]
    fn html_escapes_every_field_and_has_no_raw_markup() {
        let html = render_html(&data());
        assert!(html.starts_with("<!doctype html>"));
        // The title's angle brackets are escaped, not left as markup.
        assert!(html.contains("Input reflected &lt;into&gt; HTML"));
        assert!(html.contains("A&amp;B &lt;lab&gt;"));
        assert!(html.contains("you said &quot;&#39;&lt;&gt;"));
        // No unescaped injected tag survives.
        assert!(!html.contains("<into>"));
        assert!(!html.contains("search<x>"));
    }

    #[test]
    fn an_issue_prints_once_with_every_occurrence() {
        let html = render_html(&data());
        assert_eq!(html.matches("<div class=\"issue\">").count(), 1);
        assert!(html.contains("2 occurrences"));
        assert!(html.contains("/search&lt;x&gt;?q=1"));
        assert!(html.contains("/search&lt;x&gt;?q=2"));
        assert!(html.contains("parameter q"));
        let xml = render_xml(&data());
        assert_eq!(xml.matches("<issue ").count(), 1);
        assert_eq!(xml.matches("<occurrence ").count(), 2);
        assert!(xml.contains("<point kind=\"param\">q</point>"));
    }

    #[test]
    fn a_report_describes_the_kind_of_issue_with_its_cwe() {
        let html = render_html(&data());
        assert!(html.contains("<p class=\"sub\">About Reflected cross-site scripting</p>"));
        assert!(
            html.contains("<a href=\"https://cwe.mitre.org/data/definitions/79.html\">CWE-79</a>")
        );
        let xml = render_xml(&data());
        assert!(xml.contains(
            "<about name=\"Reflected cross-site scripting\" cwe=\"79\" cwe_url=\"https://cwe.mitre.org/data/definitions/79.html\">"
        ));
        // A kind with no clear CWE gets none.
        let mut d = data();
        d.findings[0].issue.kind = "referrer-policy-missing".into();
        let html = render_html(&d);
        assert!(html.contains("About Referrer-Policy not set"));
        assert!(!html.contains("cwe.mitre.org"));
    }

    #[test]
    fn a_report_says_when_an_issue_was_not_found_or_dismissed() {
        let mut d = data();
        let html = render_html(&d);
        assert!(!html.contains("Not found in last scan"));
        assert!(!html.contains("Dismissed"));
        d.findings[0].issue.retest_clean_at = Some(1_609_459_200_000);
        d.findings[0].issue.dismissed_at = Some(1_609_459_260_000);
        let html = render_html(&d);
        assert!(html.contains("Not found in last scan (2021-01-01 00:00:00 UTC)"));
        assert!(html.contains("Dismissed by the tester 2021-01-01 00:01:00 UTC."));
        let xml = render_xml(&d);
        assert!(xml.contains("<not_found_in_last_scan at=\"2021-01-01 00:00:00 UTC\"/>"));
        assert!(!html.contains("Not re-tested") && !xml.contains("not_retested"));
        assert!(xml.contains("<dismissed at=\"2021-01-01 00:01:00 UTC\"/>"));
        // RX-2: why an open issue was not re-tested.
        d.findings[0].issue.retest_clean_at = None;
        d.findings[0].issue.retest_note = Some("the value did not come back".to_owned());
        assert!(
            render_html(&d)
                .contains("Not re-tested by the last scan: the value did not come back.")
        );
        assert!(render_xml(&d).contains(
            "<not_retested_by_last_scan>the value did not come back</not_retested_by_last_scan>"
        ));
        // RX-5: what no answer can show, and what the tester found.
        d.findings[0].issue.retest_note = None;
        d.findings[0].issue.retest_unproven = true;
        assert!(
            render_html(&d).contains(
                "The last scan can't show whether this is gone. Check it by hand, then mark it as fixed."
            )
        );
        assert!(!render_html(&d).contains("Not re-tested"));
        assert!(render_xml(&d).contains("<last_scan_cannot_show>The last scan can"));
        d.findings[0].issue.retest_unproven = false;
        d.findings[0].issue.fixed_at = Some(1_609_459_260_000);
        let fixed = "Marked as fixed by the tester 2021-01-01 00:01:00 UTC.";
        assert!(render_html(&d).contains(fixed));
        assert!(render_xml(&d).contains("<marked_as_fixed at=\"2021-01-01 00:01:00 UTC\"/>"));
    }

    #[test]
    fn hidden_characters_in_evidence_are_shown_not_obeyed() {
        // A right-to-left override or a NUL from a target's response must not
        // reorder or cut what the reader of a report sees.
        let html = render_html(&data());
        assert!(!html.contains('\u{202e}'));
        assert!(html.contains("b\\u{202E}gnp.exe\\u{0000}"));
        let xml = render_xml(&data());
        assert!(!xml.contains('\u{202e}'));
        assert!(xml.contains("b\\u{202E}gnp.exe\\u{0000}"));
    }

    #[test]
    fn issues_count_against_their_own_origin_only() {
        let mut f = issue();
        assert!(issue_on_host("https://lab.test", &f));
        assert!(!issue_on_host("https://lab.test:8443", &f));
        f.scheme = None;
        f.port = None;
        assert!(issue_on_host("https://lab.test:8443", &f));
    }

    #[test]
    fn xml_is_escaped_and_well_formed_enough() {
        let xml = render_xml(&data());
        assert!(xml.starts_with("<?xml version=\"1.0\""));
        assert!(xml.contains("<severity>High</severity>"));
        assert!(xml.contains("<name>Input reflected &lt;into&gt; HTML</name>"));
        assert!(xml.contains("project=\"A&amp;B &lt;lab&gt;\""));
        assert!(!xml.contains("<into>"));
        assert!(xml.trim_end().ends_with("</aegis_report>"));
    }

    #[test]
    fn a_report_says_when_the_probe_with_the_evidence_was_deleted() {
        let mut d = data();
        d.findings[0].issue.evidence_deleted = true;
        d.findings[0].occurrences[0].evidence_deleted = true;
        let html = render_html(&d);
        assert!(html.contains("Evidence, whose exchange was deleted</p>"));
        assert!(html.contains("<td>#7, evidence deleted</td>"), "{html}");
        assert!(
            html.contains("<td>#7</td>"),
            "the other sighting has its own"
        );
        let xml = render_xml(&d);
        assert_eq!(
            xml.matches("<evidence exchange_deleted=\"true\">").count(),
            2
        );
    }

    #[test]
    fn empty_report_still_renders() {
        let empty = ReportData {
            project: "p".to_string(),
            generated_ms: 0,
            hosts: Vec::new(),
            findings: Vec::new(),
        };
        assert!(render_html(&empty).contains("No findings recorded."));
        assert!(render_xml(&empty).contains("<issues>"));
    }
}
