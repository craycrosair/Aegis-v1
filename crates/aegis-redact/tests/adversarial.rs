// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Synthetic secrets in every shape the boundary claims to cover never come
//! out of it, and what comes out can be put back for the same origin only.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aegis_redact::{Origin, Vault, redact_message, redact_text, redact_url, resolve_request};
use proptest::prelude::*;

/// A secret that cannot occur by chance in the surrounding text.
fn secret() -> impl Strategy<Value = String> {
    "[A-Za-z0-9!$%*()+.~-]{6,24}".prop_map(|s| format!("Zq7{s}"))
}

fn header_name_case() -> impl Strategy<Value = fn(&str) -> String> {
    prop_oneof![
        Just((|s: &str| s.to_owned()) as fn(&str) -> String),
        Just((|s: &str| s.to_ascii_lowercase()) as fn(&str) -> String),
        Just((|s: &str| s.to_ascii_uppercase()) as fn(&str) -> String),
    ]
}

fn origin() -> Origin {
    Origin::of_url("http://127.0.0.1:8000").unwrap()
}

fn assert_hidden(out: &str, secret: &str) {
    assert!(!out.contains(secret), "secret {secret:?} leaked in:\n{out}");
}

/// Every message shape, with the secret in it.
fn shapes(s: &str, case: fn(&str) -> String) -> Vec<String> {
    let form = s.replace(['%', '+'], "x");
    vec![
        format!(
            "POST /login HTTP/1.1\r\n{}: 127.0.0.1\r\n{}: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass={form}",
            case("Host"),
            case("Content-Type")
        ),
        format!("POST /login HTTP/1.1\r\n\r\nusername=bob&password={form}&remember=1"),
        format!("GET /cb?state=1&access_token={form} HTTP/1.1\r\n\r\n"),
        format!(
            "GET / HTTP/1.1\r\n{}: Bearer {s}\r\n\r\n",
            case("Authorization")
        ),
        format!(
            "GET / HTTP/1.1\r\n{}: Basic {s}\r\n\r\n",
            case("Proxy-Authorization")
        ),
        format!(
            "GET / HTTP/1.1\r\n{}: theme=dark; SESSIONID={form}; lang=en\r\n\r\n",
            case("Cookie")
        ),
        format!(
            "GET / HTTP/1.1\r\nCookie: a=1\r\n{}: sid={form}\r\n\r\n",
            case("Cookie")
        ),
        format!(
            "HTTP/1.1 200 OK\r\n{}: sid={form}; Path=/; HttpOnly; Secure\r\n\r\n",
            case("Set-Cookie")
        ),
        format!("GET / HTTP/1.1\r\n{}: {s}\r\n\r\n", case("X-Api-Key")),
        format!("GET / HTTP/1.1\r\nX-Session-Token: {s}\r\n\r\n"),
        format!(
            "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{{\"user\":\"bob\",\"auth\":{{\"pass\":\"{form}\"}}}}"
        ),
        format!(
            "POST / HTTP/1.1\r\nContent-Type: application/vnd.api+json\r\n\r\n[{{\"data\":{{\"client_secret\":\"{form}\"}}}}]"
        ),
        format!("POST / HTTP/1.1\r\n\r\n{{\"refreshToken\": \"{form}\", \"n\": 1}}"),
        format!(
            "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{{\"cut\": true, \"password\": \"{form}"
        ),
        format!(
            "POST / HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=XyZ\r\n\r\n--XyZ\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n{s}\r\n--XyZ--\r\n"
        ),
        format!(
            "POST /ws HTTP/1.1\r\nContent-Type: text/xml\r\n\r\n<Envelope><Password>{form}</Password></Envelope>"
        ),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<input type=\"hidden\" name=\"authenticity_token\" value=\"{form}\">"
        ),
        format!("HTTP/1.1 302 Found\r\nLocation: https://app.test/next?token={form}\r\n\r\n"),
        format!("GET / HTTP/1.1\r\nReferer: https://app.test/a#access_token={form}&x=1\r\n\r\n"),
        format!("POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nconfig api_key={form} done"),
        format!("GET / HTTP/1.1\r\nX-Forwarded: https://user:{form}@db.internal/\r\n\r\n"),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn no_shape_leaks(s in secret(), case in header_name_case()) {
        for message in shapes(&s, case) {
            let mut vault = Vault::new();
            let out = redact_message(&message, Some(&origin()), &mut vault);
            assert_hidden(&out, &s.replace(['%', '+'], "x"));
        }
    }

    #[test]
    fn known_token_shapes_never_leak(body in "[A-Za-z0-9_-]{20,40}") {
        let jwt = format!("eyJhbGciOiJub25lIn0.eyJ{body}.sig{body}");
        // GitHub tokens are letters and digits only.
        let gh = format!("{body}{body}").replace(['-', '_'], "a");
        for message in [
            format!("GET /?x={jwt} HTTP/1.1\r\n\r\n"),
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{{\"result\":\"{jwt}\"}}"),
            format!("HTTP/1.1 200 OK\r\n\r\nyour token is {jwt}."),
            format!("HTTP/1.1 200 OK\r\nX-Note: ghp_{gh}\r\n\r\n"),
        ] {
            let out = redact_message(&message, Some(&origin()), &mut Vault::new());
            prop_assert!(!out.contains(&jwt) && !out.contains(&format!("ghp_{gh}")), "{}", out);
        }
    }

    #[test]
    fn redaction_is_stable_and_round_trips(s in secret()) {
        let mut vault = Vault::new();
        let message = format!("POST /login?next=/ HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nCookie: sid={}\r\n\r\npassword={}", s.replace(['%', '+'], "x"), s.replace(['%', '+'], "x"));
        let once = redact_message(&message, Some(&origin()), &mut vault);
        let twice = redact_message(&once, Some(&origin()), &mut vault);
        prop_assert_eq!(&once, &twice);
        let (back, _) = resolve_request(&once, &origin(), &vault).unwrap();
        prop_assert_eq!(back, message);
    }

    #[test]
    fn arbitrary_input_never_panics(text in "\\PC{0,400}") {
        let mut vault = Vault::new();
        let _ = redact_message(&text, Some(&origin()), &mut vault);
        let _ = redact_text(&text, None, &mut vault);
        let _ = redact_url(&text, None, &mut vault);
        let _ = resolve_request(&text, &origin(), &vault);
    }
}

#[test]
fn the_reported_case() {
    // 0.11.0 hand test: this body reached the agent in clear.
    let mut vault = Vault::new();
    let out = redact_message(
        "POST /login HTTP/1.1\r\nHost: 127.0.0.1:8000\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 27\r\n\r\nuser=admin&pass=password123",
        Some(&origin()),
        &mut vault,
    );
    assert_hidden(&out, "password123");
    assert!(out.contains("user=admin"));
}
