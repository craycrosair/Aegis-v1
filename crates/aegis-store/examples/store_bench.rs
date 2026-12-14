// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! P4, second half: the same measurements through the real store API.
//!
//! `cargo run --release -p aegis-store --example store_bench -- <rows>`

#![allow(clippy::print_stdout, clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use aegis_model::Scheme;
use aegis_store::{ExchangeSource, HistoryFilter, NewExchange, ProjectDb, Store};

const BASE_TIME: i64 = 1_790_000_000_000;
const STEP_MS: i64 = 250;
const PAGE: u32 = 100;

const SEGMENTS: [&str; 24] = [
    "api", "v1", "v2", "users", "orders", "products", "search", "login", "logout", "static",
    "assets", "images", "admin", "settings", "profile", "cart", "checkout", "reports", "export",
    "upload", "download", "health", "metrics", "graphql",
];

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn skewed(&mut self, n: u64) -> u64 {
        let a = self.below(n);
        let b = self.below(n);
        (a * b) / n
    }
    fn pick<T: Copy>(&mut self, table: &[(T, u64)]) -> T {
        let total = table.iter().map(|(_, w)| w).sum();
        let mut roll = self.below(total);
        for &(value, weight) in table {
            if roll < weight {
                return value;
            }
            roll -= weight;
        }
        table[0].0
    }
}

fn host(n: u64) -> String {
    format!("svc{n}.app{}.example.test", n % 7)
}

fn exchange(rng: &mut Rng, i: u64) -> NewExchange {
    let mut path = String::new();
    for _ in 0..=rng.below(3) {
        path.push('/');
        path.push_str(SEGMENTS[rng.skewed(24) as usize]);
    }
    path.push_str(&format!("/{}", rng.below(1_000_000)));
    if rng.below(3) == 0 {
        path.push_str(&format!("?page={}&q={:x}", rng.below(50), rng.next() >> 40));
    }
    if rng.below(10_000) == 0 {
        path.push_str("&debug=zzneedle");
    }
    let host = host(rng.skewed(200));
    let method = rng.pick(&[
        ("GET", 70),
        ("POST", 20),
        ("PUT", 4),
        ("OPTIONS", 3),
        ("DELETE", 2),
        ("HEAD", 1),
    ]);
    let status = rng.pick(&[
        (200u16, 70),
        (304, 8),
        (404, 8),
        (302, 4),
        (301, 3),
        (401, 3),
        (403, 2),
        (500, 2),
    ]);
    let https = rng.below(10) < 9;
    let request_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: synthetic\r\nCookie: sid={:032x}\r\n\r\n",
        rng.next()
    );
    NewExchange {
        source: ExchangeSource::Proxy,
        started_at: BASE_TIME + i as i64 * STEP_MS + rng.below(200) as i64,
        duration_ms: Some(rng.below(900) as i64),
        scheme: if https { Scheme::Https } else { Scheme::Http },
        host,
        port: if https { 443 } else { 80 },
        remote_ip: Some("203.0.113.7".to_owned()),
        http_version: "HTTP/1.1".to_owned(),
        method: method.to_owned(),
        path,
        status: Some(status),
        mime: Some("application/json".to_owned()),
        request_head: request_head.into_bytes(),
        response_head: Some(
            format!("HTTP/1.1 {status}\r\nServer: synthetic\r\nCache-Control: no-store\r\n\r\n")
                .into_bytes(),
        ),
        response_size: Some(rng.below(200_000) as i64),
        in_scope: true,
        error: None,
    }
}

type Make = Box<dyn Fn(&mut Rng) -> HistoryFilter>;

fn queries(rows: u64) -> Vec<(&'static str, Make)> {
    let span = rows as i64 * STEP_MS;
    let window = move |rng: &mut Rng| {
        let from = BASE_TIME + rng.below(span as u64 * 9 / 10) as i64;
        (Some(from), Some(from + span / 20))
    };
    let host_is = |h: String| HistoryFilter {
        host: Some(h),
        ..HistoryFilter::default()
    };
    let contains = |s: &str| HistoryFilter {
        url_contains: Some(s.to_owned()),
        ..HistoryFilter::default()
    };
    let prefix = |s: String| HistoryFilter {
        path_prefix: Some(s),
        ..HistoryFilter::default()
    };
    let list: Vec<(&'static str, Make)> = vec![
        ("first page", Box::new(|_| HistoryFilter::default())),
        ("host, busy", Box::new(move |_| host_is(host(0)))),
        (
            "host, quiet",
            Box::new(move |r| host_is(host(150 + r.below(50)))),
        ),
        (
            "host, absent",
            Box::new(move |_| host_is("absent.example.test".to_owned())),
        ),
        (
            "method, rare",
            Box::new(|_| HistoryFilter {
                method: Some("HEAD".to_owned()),
                ..HistoryFilter::default()
            }),
        ),
        (
            "status 200",
            Box::new(|_| HistoryFilter {
                status: Some(200),
                ..HistoryFilter::default()
            }),
        ),
        (
            "status 500",
            Box::new(|_| HistoryFilter {
                status: Some(500),
                ..HistoryFilter::default()
            }),
        ),
        (
            "time range",
            Box::new(move |r| {
                let (from, to) = window(r);
                HistoryFilter {
                    from,
                    to,
                    ..HistoryFilter::default()
                }
            }),
        ),
        (
            "combined host+method+status+time",
            Box::new(move |r| {
                let (from, to) = window(r);
                HistoryFilter {
                    from,
                    to,
                    host: Some(host(r.below(20))),
                    method: Some("POST".to_owned()),
                    status: Some(401),
                    ..HistoryFilter::default()
                }
            }),
        ),
        (
            "path prefix",
            Box::new(move |r| prefix(format!("/{}/", SEGMENTS[r.below(24) as usize]))),
        ),
        (
            "path prefix, absent",
            Box::new(move |_| prefix("/qqqabsent/".to_owned())),
        ),
        ("substring, common", Box::new(move |_| contains("users"))),
        ("substring, rare", Box::new(move |_| contains("zzneedle"))),
        (
            "substring, absent",
            Box::new(move |_| contains("qqqabsent")),
        ),
        (
            "substring host/path",
            Box::new(move |_| contains("example.test/users/")),
        ),
        (
            "substring+host+status",
            Box::new(move |_| HistoryFilter {
                url_contains: Some("orders".to_owned()),
                host: Some(host(1)),
                status: Some(404),
                ..HistoryFilter::default()
            }),
        ),
        (
            "substring, 2 chars (scan)",
            Box::new(move |_| contains("qz")),
        ),
    ];
    list
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let i = ((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i].as_secs_f64() * 1000.0
}

fn load(db: &ProjectDb, rng: &mut Rng, from: u64, count: u64) {
    let batch: Vec<NewExchange> = (from..from + count).map(|i| exchange(rng, i)).collect();
    db.record_exchanges(&batch).unwrap();
}

fn main() {
    let rows: u64 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .expect("usage: <rows>");
    let dir =
        tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR").to_owned() + "/../../target").unwrap();
    let store = Store::open(&dir.path().join("data")).unwrap();
    let project = store.create_project("bench").unwrap();
    let db = Arc::new(store.open_project(&project.id).unwrap());
    let mut rng = Rng(0x5eed_cafe_f00d_1234);

    println!("rows {rows}  page {PAGE}");
    let start = Instant::now();
    let mut done = 0;
    while done < rows {
        let n = 1000.min(rows - done);
        load(&db, &mut rng, done, n);
        done += n;
    }
    println!(
        "bulk insert (1000/tx): {:.0} rows/s",
        rows as f64 / start.elapsed().as_secs_f64()
    );
    let singles = 2000;
    let start = Instant::now();
    for i in 0..singles {
        db.record_exchange(&exchange(&mut rng, rows + i)).unwrap();
    }
    println!(
        "single-row commits: {:.0} rows/s",
        singles as f64 / start.elapsed().as_secs_f64()
    );
    let file = dir.path().join("data/projects").join(project.id.as_str());
    let bytes: u64 = std::fs::read_dir(file)
        .unwrap()
        .map(|e| e.unwrap().metadata().unwrap().len())
        .sum();
    println!("database files: {:.1} MiB", bytes as f64 / 1048576.0);

    println!("\n| query | n | rows | p50 ms | p95 ms | p99 ms |\n|---|---|---|---|---|---|");
    let mut qrng = Rng(42);
    for (name, make) in queries(rows) {
        db.history(&make(&mut qrng), None, PAGE).unwrap();
        let mut times = Vec::new();
        let mut found = 0;
        let budget = Instant::now();
        while times.len() < 300 && (times.len() < 20 || budget.elapsed() < Duration::from_secs(8)) {
            let filter = make(&mut qrng);
            let start = Instant::now();
            let page = db.history(&filter, None, PAGE).unwrap();
            times.push(start.elapsed());
            found = page.entries.len();
        }
        times.sort();
        println!(
            "| {name} | {} | {found} | {:.2} | {:.2} | {:.2} |",
            times.len(),
            percentile(&times, 0.50),
            percentile(&times, 0.95),
            percentile(&times, 0.99)
        );
    }

    // One writer commits batches of 20 while three readers run the mix. They
    // share the store's single reader connection, as the app does.
    let stop = Arc::new(AtomicBool::new(false));
    let written = Arc::new(AtomicU64::new(0));
    let writer = {
        let (stop, written, db) = (stop.clone(), written.clone(), db.clone());
        std::thread::spawn(move || {
            let mut rng = Rng(7);
            let mut at = rows + singles;
            while !stop.load(Ordering::Relaxed) {
                load(&db, &mut rng, at, 20);
                at += 20;
                written.fetch_add(20, Ordering::Relaxed);
            }
        })
    };
    let readers: Vec<_> = (0..3u64)
        .map(|t| {
            let db = db.clone();
            std::thread::spawn(move || {
                let mut mix = queries(rows);
                mix.retain(|(name, _)| !name.ends_with("(scan)"));
                let mut rng = Rng(100 + t);
                let mut times = Vec::new();
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(10) {
                    let filter = (mix[rng.below(mix.len() as u64) as usize].1)(&mut rng);
                    let begin = Instant::now();
                    db.history(&filter, None, PAGE).unwrap();
                    times.push(begin.elapsed());
                }
                times
            })
        })
        .collect();
    let mut times: Vec<Duration> = readers
        .into_iter()
        .flat_map(|r| r.join().unwrap())
        .collect();
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();
    times.sort();
    println!(
        "\nconcurrent 10 s: writer {:.0} rows/s; 3 readers {} queries, p50 {:.2} ms, p95 {:.2} ms, p99 {:.2} ms",
        written.load(Ordering::Relaxed) as f64 / 10.0,
        times.len(),
        percentile(&times, 0.50),
        percentile(&times, 0.95),
        percentile(&times, 0.99)
    );
    db.integrity_check().unwrap();
    println!("integrity check: ok");
    let peak = std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|l| l.starts_with("VmHWM:"))
        .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        .unwrap_or(0);
    println!("process peak RSS: {:.0} MiB", peak as f64 / 1024.0);
}
