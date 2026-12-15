// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! Scan reports. Turns the findings a project holds, with a summary of the
//! hosts covered, into a self-contained HTML page or an XML document for
//! archiving or sharing. The rendering is pure, so it is tested without a
//! store; everything it prints is escaped for its format.

use std::fmt::Write as _;

use aegis_model::{ErrorCode, ProjectId, ScanConfidence, ScanIssue, ScanSeverity, Scheme};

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
    pub findings: Vec<ScanIssue>,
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

/// Counts of each severity, worst first.
fn severity_counts(findings: &[ScanIssue]) -> [(ScanSeverity, usize); 4] {
    let order = [
        ScanSeverity::High,
        ScanSeverity::Medium,
        ScanSeverity::Low,
        ScanSeverity::Info,
    ];
    order.map(|s| (s, findings.iter().filter(|f| f.severity == s).count()))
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
fn format_utc(ms: i64) -> String {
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
    pub async fn scan_report(
        &self,
        id: &ProjectId,
        project: String,
        format: String,
    ) -> Result<String> {
        let this = self.clone();
        let owned = id.clone();
        let result = blocking(move || {
            let db = this.db(&owned)?;
            let findings = db.scan_findings().map_err(from_store)?;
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
                    .filter(|f| host_label_matches(&h.label, &f.host))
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
                "burp-issues" => crate::interop::burp_issues_xml(&db, data.findings),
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

/// Whether a host label like `https://lab.test:8080` is for the given host.
fn host_label_matches(label: &str, host: &str) -> bool {
    let after = label.split("://").nth(1).unwrap_or(label);
    let bare = after.split(':').next().unwrap_or(after);
    bare == host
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
    let _ = writeln!(
        out,
        "</p>\n<p class=\"sub\">{} findings total.</p>",
        data.findings.len()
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
    for f in &data.findings {
        out.push_str("<div class=\"issue\">\n");
        let _ = writeln!(out, "<h3>{}</h3>", escape_html(&f.title));
        let _ = writeln!(
            out,
            "<p><span class=\"pill {}\">{}</span> <span class=\"sub\">{} confidence</span></p>",
            severity_word(f.severity).to_ascii_lowercase(),
            severity_word(f.severity),
            confidence_word(f.confidence)
        );
        let _ = writeln!(
            out,
            "<p class=\"where\">{}{}</p>",
            escape_html(&f.host),
            escape_html(&f.path)
        );
        let _ = writeln!(out, "<p>{}</p>", escape_html(&f.detail));
        if let Some(ev) = &f.evidence {
            let _ = writeln!(
                out,
                "<p class=\"sub\">Evidence</p>\n<pre>{}</pre>",
                escape_html(ev)
            );
        }
        let _ = writeln!(
            out,
            "<p class=\"sub\">Remediation</p>\n<p>{}</p>",
            escape_html(&f.remediation)
        );
        out.push_str("</div>\n");
    }

    out.push_str("</body></html>\n");
    out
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
    for f in &data.findings {
        out.push_str("    <issue>\n");
        let _ = writeln!(out, "      <name>{}</name>", escape_xml(&f.title));
        let _ = writeln!(out, "      <kind>{}</kind>", escape_xml(&f.kind));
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
        let _ = writeln!(out, "      <host>{}</host>", escape_xml(&f.host));
        let _ = writeln!(out, "      <path>{}</path>", escape_xml(&f.path));
        let _ = writeln!(out, "      <detail>{}</detail>", escape_xml(&f.detail));
        if let Some(ev) = &f.evidence {
            let _ = writeln!(out, "      <evidence>{}</evidence>", escape_xml(ev));
        }
        let _ = writeln!(
            out,
            "      <remediation>{}</remediation>",
            escape_xml(&f.remediation)
        );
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
            host: "lab.test".to_string(),
            path: "/search?q=<x>".to_string(),
            exchange_id: Some(7),
            evidence: Some("you said \"'<>".to_string()),
            created_at: 0,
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
            findings: vec![issue()],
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
        assert!(!html.contains("q=<x>"));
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
