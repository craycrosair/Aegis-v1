// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! The independent review's corpus (ADR-0042 review, appendix A): every shape
//! it ran, passed through the boundary exactly as an agent's answer is, by
//! `redact_message` for the exchange's origin and then `redact_text` with no
//! origin. None may show the secret.
//!
//! Two shapes stay known limits and are not here: a form name encoded twice
//! (`pass%2577ord`, which the server does not read as `password` either), and
//! a pair inside an opaque base64 blob whose value has never been seen.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_redact::{Origin, Vault, redact_message, redact_text};

/// Assembled at run time so secret scanners do not flag the source.
fn secret() -> String {
    ["Zq7", "S3cr", "3tQx"].concat()
}

fn shapes(s: &str) -> Vec<(&'static str, String)> {
    let form = |body: &str| {
        format!(
            "POST /f HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n{body}"
        )
    };
    let json = |body: &str| {
        format!(
            "POST /j HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/json\r\n\r\n{body}"
        )
    };
    let response =
        |ct: &str, body: &str| format!("HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\n\r\n{body}");
    let header = |line: &str| format!("GET / HTTP/1.1\r\nHost: app.test\r\n{line}\r\n\r\n");
    let b64 = {
        // base64 of "user:{s}", made here rather than written out.
        let raw = format!("user:{s}");
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in raw.as_bytes().chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    };
    vec![
        // Forms.
        ("form", form(&format!("user=a&password={s}"))),
        (
            "form with charset",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded; charset=UTF-8\r\n\r\nuser=a&passwd={s}"
            ),
        ),
        (
            "form with ; separators",
            form(&format!("user=a;password={s};x=1")),
        ),
        ("form with %XX names", form(&format!("pass%77ord={s}"))),
        (
            "form with the wrong type",
            format!("POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nuser=a&password={s}"),
        ),
        (
            "form with no type",
            format!("POST / HTTP/1.1\r\n\r\nuser=a&password={s}"),
        ),
        (
            "form chunked",
            format!(
                "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n1d\r\nuser=a&password={s}\r\n0\r\n\r\n"
            ),
        ),
        (
            "form pass1 and pass2",
            form(&format!("user=a&pass1={s}&pass2={s}")),
        ),
        ("form pw", form(&format!("pw={s}"))),
        ("form passcode", form(&format!("passcode={s}"))),
        (
            "form client_secret",
            form(&format!("grant_type=x&client_secret={s}")),
        ),
        (
            "form SAMLResponse",
            form(&format!("SAMLResponse={s}&RelayState=x")),
        ),
        (
            "form holding URL-encoded JSON",
            form(&format!("payload=%7B%22password%22%3A%22{s}%22%7D")),
        ),
        // Queries, fragments and URLs.
        (
            "query",
            format!("GET /cb?access_token={s}&x=1 HTTP/1.1\r\n\r\n"),
        ),
        (
            "query api_key",
            format!("GET /v1?api_key={s} HTTP/1.1\r\n\r\n"),
        ),
        (
            "fragment in Referer",
            header(&format!("Referer: https://app.test/a#access_token={s}&x=1")),
        ),
        (
            "URL user info in Referer",
            header(&format!("Referer: https://u:{s}@app.test/")),
        ),
        (
            "Location",
            format!("HTTP/1.1 302 Found\r\nLocation: https://app.test/next?token={s}\r\n\r\n"),
        ),
        (
            "Link",
            format!("HTTP/1.1 200 OK\r\nLink: <https://app.test/p?token={s}>; rel=next\r\n\r\n"),
        ),
        // Cookies.
        ("cookie", header(&format!("Cookie: theme=dark; sid={s}"))),
        ("quoted cookie", header(&format!("Cookie: sid=\"{s}\""))),
        (
            "cookie without spaces",
            header(&format!("Cookie: a=1;sid={s}")),
        ),
        (
            "Set-Cookie",
            format!("HTTP/1.1 200 OK\r\nSet-Cookie: sid={s}; Path=/\r\n\r\n"),
        ),
        (
            "two Set-Cookie, mixed case",
            format!("HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nsEt-CoOkIe: sid={s}; HttpOnly\r\n\r\n"),
        ),
        // Credential headers.
        (
            "Authorization bearer",
            header(&format!("Authorization: Bearer {s}")),
        ),
        (
            "Authorization digest",
            header(&format!(
                "Authorization: Digest username=\"a\", response=\"{s}\""
            )),
        ),
        (
            "Authorization with no scheme",
            header(&format!("Authorization: {s}")),
        ),
        (
            "Authorization folded",
            format!("GET / HTTP/1.1\r\nAuthorization: Basic\r\n  {s}\r\n\r\n"),
        ),
        (
            "Authorization mixed case with a tab",
            header(&format!("aUtHoRiZaTiOn:\tBearer {s}")),
        ),
        (
            "two Authorization headers",
            format!(
                "GET / HTTP/1.1\r\nAuthorization: Bearer x\r\nAuthorization: Bearer {s}\r\n\r\n"
            ),
        ),
        (
            "Basic credentials",
            header(&format!("Authorization: Basic {b64}")),
        ),
        (
            "Proxy-Authorization",
            header(&format!("Proxy-Authorization: Bearer {s}")),
        ),
        ("Private-Token", header(&format!("Private-Token: {s}"))),
        ("X-Vault-Token", header(&format!("X-Vault-Token: {s}"))),
        ("X-Api-Key", header(&format!("X-Api-Key: {s}"))),
        ("X-Auth-Token", header(&format!("X-Auth-Token: {s}"))),
        ("X-CSRF-Token", header(&format!("X-CSRF-Token: {s}"))),
        (
            "X-Amz-Security-Token",
            header(&format!("X-Amz-Security-Token: {s}")),
        ),
        ("X-Key", header(&format!("X-Key: {s}"))),
        ("X-Functions-Key", header(&format!("X-Functions-Key: {s}"))),
        (
            "X-Hub-Signature-256",
            header(&format!("X-Hub-Signature-256: sha256={s}")),
        ),
        // JSON.
        (
            "JSON nested",
            json(&format!("{{\"a\":{{\"b\":{{\"password\":\"{s}\"}}}}}}")),
        ),
        (
            "JSON in an array",
            json(&format!("{{\"tokens\":[\"{s}\"]}}")),
        ),
        (
            "JSON under a secret key",
            json(&format!("{{\"credentials\":{{\"user\":\"{s}\"}}}}")),
        ),
        (
            "JSON escaped key",
            json(&format!("{{\"p\\u0061ssword\":\"{s}\"}}")),
        ),
        (
            "JSON with a BOM",
            json(&format!("\u{feff}{{\"password\":\"{s}\"}}")),
        ),
        (
            "JSON +json",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: application/vnd.api+json\r\n\r\n{{\"secret\":\"{s}\"}}"
            ),
        ),
        (
            "NDJSON",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: application/x-ndjson\r\n\r\n{{\"a\":1}}\n{{\"password\":\"{s}\"}}\n"
            ),
        ),
        (
            "JSON with the wrong type",
            format!("POST / HTTP/1.1\r\nContent-Type: text/html\r\n\r\n{{\"password\":\"{s}\"}}"),
        ),
        (
            "JSON access_token response",
            response(
                "application/json",
                &format!("{{\"access_token\":\"{s}\",\"expires_in\":3600}}"),
            ),
        ),
        (
            "JSON refresh_token",
            json(&format!("{{\"refresh_token\": \"{s}\"}}")),
        ),
        (
            "JSON pw",
            json(&format!("{{\"user\":\"a\",\"pw\":\"{s}\"}}")),
        ),
        (
            "JSON name/value list",
            json(&format!("[{{\"name\":\"password\",\"value\":\"{s}\"}}]")),
        ),
        (
            "GraphQL inline argument",
            json(&format!(
                "{{\"query\":\"mutation {{ login(user:\\\"a\\\", password:\\\"{s}\\\") {{ ok }} }}\"}}"
            )),
        ),
        (
            "JSON string holding a form",
            json(&format!("{{\"body\":\"user=a&password={s}\"}}")),
        ),
        (
            "JSON string holding JSON",
            json(&format!("{{\"data\":\"{{\\\"token\\\":\\\"{s}\\\"}}\"}}")),
        ),
        // Multipart.
        (
            "multipart quoted",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=\"B\"\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{s}\r\n--B--\r\n"
            ),
        ),
        (
            "multipart unquoted",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=password\r\n\r\n{s}\r\n--B--\r\n"
            ),
        ),
        (
            "multipart JSON part",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=B\r\n\r\n--B\r\nContent-Disposition: form-data; name=\"meta\"\r\nContent-Type: application/json\r\n\r\n{{\"token\":\"{s}\"}}\r\n--B--\r\n"
            ),
        ),
        (
            "multipart with the wrong boundary",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=WRONG\r\n\r\n--real\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{s}\r\n--real--\r\n"
            ),
        ),
        // XML and HTML.
        (
            "XML element",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<a><password>{s}</password></a>"
            ),
        ),
        (
            "XML namespace",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: application/soap+xml\r\n\r\n<wsse:Password Type=\"t\">{s}</wsse:Password>"
            ),
        ),
        (
            "XML attribute",
            format!("POST / HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<auth token=\"{s}\"/>"),
        ),
        (
            "XML CDATA",
            format!(
                "POST / HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<login><password><![CDATA[{s}]]></password></login>"
            ),
        ),
        (
            "HTML password input",
            response(
                "text/html",
                &format!("<input type=\"password\" name=\"p\" value=\"{s}\">"),
            ),
        ),
        (
            "HTML hidden CSRF input",
            response(
                "text/html",
                &format!("<input type=\"hidden\" name=\"authenticity_token\" value=\"{s}\">"),
            ),
        ),
        (
            "HTML unquoted input",
            response(
                "text/html",
                &format!("<input type=hidden name=csrf value={s}>"),
            ),
        ),
        (
            "HTML meta csrf-token",
            response(
                "text/html",
                &format!("<meta name=\"csrf-token\" content=\"{s}\">"),
            ),
        ),
        (
            "JavaScript object",
            response(
                "text/html",
                &format!("<script>var cfg = {{apiKey: \"{s}\"}};</script>"),
            ),
        ),
        // Text.
        (
            "KEY=value",
            response("text/plain", &format!("API_KEY={s}\nDEBUG=1")),
        ),
        (
            "export line",
            response("text/plain", &format!("export SECRET_TOKEN={s}")),
        ),
        (
            "YAML nested key",
            response("text/yaml", &format!("db:\n  password: {s}\n  host: x\n")),
        ),
    ]
}

#[test]
fn no_shape_in_the_review_corpus_leaks() {
    let s = secret();
    let origin = Origin::of_url("http://app.test:80").unwrap();
    let shapes = shapes(&s);
    assert_eq!(
        shapes.len(),
        72,
        "the review's 74 shapes less the two known limits"
    );
    let mut leaked = Vec::new();
    for (name, message) in &shapes {
        let mut vault = Vault::new();
        let once = redact_message(message, Some(&origin), &mut vault);
        let out = redact_text(&once, None, &mut vault);
        if out.contains(&s) || out.contains(&s[3..]) {
            leaked.push(format!("{name}:\n{out}"));
        }
    }
    assert!(
        leaked.is_empty(),
        "{} leaked:\n{}",
        leaked.len(),
        leaked.join("\n---\n")
    );
}
