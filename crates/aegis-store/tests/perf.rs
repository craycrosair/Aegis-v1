// SPDX-FileCopyrightText: 2026 The Aegis Authors
// SPDX-License-Identifier: Apache-2.0
//! Measurements behind docs/releases/0.12.0/PERFORMANCE.md. Ignored by
//! default: they time this machine, not correctness. Run with
//!
//!   cargo test --release -p aegis-store --test perf -- --ignored --nocapture
//!
//! Each prints one line per measurement; the numbers are copied into the
//! document with the machine they came from.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stdout
)]

use std::time::{Duration, Instant};

use aegis_model::Scheme;
use aegis_store::{
    CapturedBody, CapturedRequest, CapturedResponse, ExchangeSource, HistoryFilter, Store,
};

/// A browser-sized exchange: about 600 bytes of request head, a 2 KiB form
/// body, and a 6 KiB HTML response, each different so bodies do not dedupe.
fn exchange(i: usize) -> (CapturedRequest, CapturedResponse) {
    let head = format!(
        "POST /app/item/{i}?view=full HTTP/1.1\r\nHost: lab.test\r\nUser-Agent: Mozilla/5.0 \
         (X11; Linux x86_64) Gecko/20100101 Firefox/128.0\r\nAccept: text/html,application/xhtml+xml\
         \r\nAccept-Language: en-GB,en;q=0.5\r\nCookie: session=s{i:08}; theme=dark\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 2048\r\n\r\n"
    )
    .into_bytes();
    let body = format!("{i:08}").repeat(256).into_bytes();
    let response_head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 6144\r\n\
         Set-Cookie: seen={i}\r\n\r\n"
    )
    .into_bytes();
    let page = format!("<p>row {i:08}</p>").repeat(6144 / 16).into_bytes();
    let request = CapturedRequest {
        source: ExchangeSource::Proxy,
        started_at: 1_000 + i as i64,
        scheme: Scheme::Https,
        host: "lab.test".to_owned(),
        port: 443,
        http_version: "HTTP/1.1".to_owned(),
        method: "POST".to_owned(),
        path: format!("/app/item/{i}?view=full"),
        search_text: String::from_utf8_lossy(&head).into_owned(),
        head,
        body: Some(CapturedBody {
            size: body.len() as u64,
            data: body,
            truncated: false,
        }),
        in_scope: true,
        original: None,
        note: None,
    };
    let response = CapturedResponse {
        duration_ms: Some(12),
        hold_ms: None,
        remote_ip: Some("127.0.0.1".to_owned()),
        upstream: None,
        http_version: None,
        status: Some(200),
        mime: Some("text/html".to_owned()),
        search_text: String::from_utf8_lossy(&page[..1024]).into_owned(),
        head: Some(response_head),
        body: Some(CapturedBody {
            size: page.len() as u64,
            data: page,
            truncated: false,
        }),
        original: None,
        note: None,
        error: None,
    };
    (request, response)
}

fn per_second(n: usize, took: Duration) -> f64 {
    n as f64 / took.as_secs_f64()
}

#[test]
#[ignore = "measurement, run by hand for PERFORMANCE.md"]
fn recording_rate_and_history_read_latency() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let project = store.create_project("perf").unwrap();
    let db = store.open_project(&project.id).unwrap();

    // 1. Recording as the proxy does it: one attempt, then its response.
    let n = 5_000;
    let started = Instant::now();
    for i in 0..n {
        let (request, response) = exchange(i);
        let id = db.begin_exchange(&request).unwrap();
        db.complete_exchange(id, &response).unwrap();
    }
    let took = started.elapsed();
    println!(
        "record: {n} exchanges (begin + complete) in {:.2} s = {:.0} exchanges/s, {:.2} ms each",
        took.as_secs_f64(),
        per_second(n, took),
        took.as_secs_f64() * 1000.0 / n as f64
    );

    // 2. Grow to 50,000 and read the first page with its total, as History
    //    and the Dashboard do every few seconds.
    for i in n..50_000 {
        let (request, response) = exchange(i);
        let id = db.begin_exchange(&request).unwrap();
        db.complete_exchange(id, &response).unwrap();
    }
    for (label, filter) in [
        ("everything", HistoryFilter::default()),
        (
            "proxied only",
            HistoryFilter {
                source: Some(ExchangeSource::Proxy),
                ..HistoryFilter::default()
            },
        ),
        (
            "url contains item/4",
            HistoryFilter {
                url_contains: Some("item/4".to_owned()),
                ..HistoryFilter::default()
            },
        ),
        (
            "text 00012345",
            HistoryFilter {
                text: Some("00012345".to_owned()),
                ..HistoryFilter::default()
            },
        ),
    ] {
        let runs = 20;
        let started = Instant::now();
        let mut total = None;
        for _ in 0..runs {
            total = db.history(&filter, None, 100).unwrap().total;
        }
        let took = started.elapsed();
        println!(
            "history first page of 100 with total over 50,000 rows, {label}: {:.2} ms (total {total:?})",
            took.as_secs_f64() * 1000.0 / f64::from(runs)
        );
    }

    // 3. The scope read every policy check makes.
    let runs = 10_000;
    let started = Instant::now();
    for _ in 0..runs {
        let _ = db.scope().unwrap();
    }
    let took = started.elapsed();
    println!(
        "scope read: {:.1} µs each",
        took.as_secs_f64() * 1e6 / f64::from(runs)
    );
}
