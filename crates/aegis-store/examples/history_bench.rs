// SPDX-FileCopyrightText: 2026 craycrosair
// SPDX-License-Identifier: LicenseRef-Proprietary
//! P4: can SQLite search large HTTP histories fast enough, and at what cost?
//!
//! `cargo run --release -p aegis-store --example history_bench -- <rows> [variant...]`
//!
//! Data is synthetic and reproducible (fixed seed). Bodies are not generated:
//! they live in their own table and are never indexed by these queries.

// A benchmark prints its results and should stop loudly on any failure.
#![allow(clippy::print_stdout, clippy::unwrap_used, clippy::expect_used)]

use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use rusqlite::{Connection, params_from_iter, types::Value};

const BASE_TIME: i64 = 1_790_000_000_000;
const STEP_MS: i64 = 250;
const PAGE: usize = 100;

const TABLE: &str = "
CREATE TABLE exchange (
    id INTEGER PRIMARY KEY,
    source TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    duration_ms INTEGER,
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    remote_ip TEXT,
    http_version TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER,
    mime TEXT,
    request_size INTEGER NOT NULL,
    response_size INTEGER NOT NULL,
    request_head BLOB NOT NULL,
    response_head BLOB
);";

const IDX_DRAFT: &str = "
CREATE INDEX x_time ON exchange(started_at);
CREATE INDEX x_origin ON exchange(host, port, scheme);
CREATE INDEX x_status ON exchange(status);";

const IDX_COMPOSITE: &str = "
CREATE INDEX x_time ON exchange(started_at);
CREATE INDEX x_host ON exchange(host, started_at);
CREATE INDEX x_method ON exchange(method, started_at);
CREATE INDEX x_status ON exchange(status, started_at);
CREATE INDEX x_path ON exchange(path);";

const FTS: &str = "
CREATE VIRTUAL TABLE url_fts USING fts5(url, content='', contentless_delete=1, tokenize='trigram');";

/// name, indexes, trigram index on the URL
const VARIANTS: [(&str, &str, bool); 4] = [
    ("none", "", false),
    ("draft", IDX_DRAFT, false),
    ("composite", IDX_COMPOSITE, false),
    ("composite+trigram", IDX_COMPOSITE, true),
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
    /// Skewed towards small values, like real host popularity.
    fn skewed(&mut self, n: u64) -> u64 {
        let a = self.below(n);
        let b = self.below(n);
        (a * b) / n
    }
    fn weighted<T: Copy>(&mut self, table: &[(T, u64)]) -> T {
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

const SEGMENTS: [&str; 24] = [
    "api", "v1", "v2", "users", "orders", "products", "search", "login", "logout", "static",
    "assets", "images", "admin", "settings", "profile", "cart", "checkout", "reports", "export",
    "upload", "download", "health", "metrics", "graphql",
];

struct Row {
    started_at: i64,
    host: String,
    method: &'static str,
    path: String,
    status: i64,
    mime: &'static str,
    https: bool,
}

fn host(n: u64) -> String {
    format!("svc{n}.app{}.example.test", n % 7)
}

fn row(rng: &mut Rng, i: u64) -> Row {
    let mut path = String::new();
    for _ in 0..=rng.below(3) {
        path.push('/');
        path.push_str(SEGMENTS[rng.skewed(24) as usize]);
    }
    path.push_str(&format!("/{}", rng.below(1_000_000)));
    if rng.below(3) == 0 {
        path.push_str(&format!("?page={}&q={:x}", rng.below(50), rng.next() >> 40));
    }
    // A rare marker: about 1 in 10 000 rows.
    if rng.below(10_000) == 0 {
        path.push_str("&debug=zzneedle");
    }
    Row {
        started_at: BASE_TIME + i as i64 * STEP_MS + rng.below(200) as i64,
        host: host(rng.skewed(200)),
        method: rng.weighted(&[
            ("GET", 70),
            ("POST", 20),
            ("PUT", 4),
            ("OPTIONS", 3),
            ("DELETE", 2),
            ("HEAD", 1),
        ]),
        path,
        status: rng.weighted(&[
            (200, 70),
            (304, 8),
            (404, 8),
            (302, 4),
            (301, 3),
            (401, 3),
            (403, 2),
            (500, 2),
        ]),
        mime: rng.weighted(&[
            ("application/json", 45),
            ("text/html", 20),
            ("application/javascript", 15),
            ("image/png", 12),
            ("text/css", 8),
        ]),
        https: rng.below(10) < 9,
    }
}

fn open(path: &Path) -> Connection {
    let db = Connection::open(path).unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db.pragma_update(None, "journal_mode", "WAL").unwrap();
    db.pragma_update(None, "synchronous", "NORMAL").unwrap();
    db.pragma_update(None, "cache_size", -16_000).unwrap();
    db
}

fn insert(db: &mut Connection, rng: &mut Rng, from: u64, count: u64, fts: bool) {
    let tx = db.transaction().unwrap();
    {
        let mut row_stmt = tx
            .prepare_cached(
                "INSERT INTO exchange (source, started_at, duration_ms, scheme, host, port,
                 remote_ip, http_version, method, path, status, mime, request_size,
                 response_size, request_head, response_head)
                 VALUES ('proxy',?1,?2,?3,?4,?5,'203.0.113.7','HTTP/1.1',?6,?7,?8,?9,?10,?11,?12,?13)",
            )
            .unwrap();
        for i in from..from + count {
            let r = row(rng, i);
            let request_head = format!(
                "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) synthetic\r\nAccept: */*\r\nCookie: sid={:032x}\r\n\r\n",
                r.method,
                r.path,
                r.host,
                rng.next()
            );
            let response_head = format!(
                "HTTP/1.1 {}\r\nContent-Type: {}\r\nServer: synthetic\r\nCache-Control: no-store\r\nX-Request-Id: {:016x}\r\n\r\n",
                r.status,
                r.mime,
                rng.next()
            );
            let (scheme, port) = if r.https {
                ("https", 443)
            } else {
                ("http", 80)
            };
            row_stmt
                .execute(rusqlite::params![
                    r.started_at,
                    rng.below(900) as i64,
                    scheme,
                    r.host,
                    port,
                    r.method,
                    r.path,
                    r.status,
                    r.mime,
                    request_head.len() as i64,
                    rng.below(200_000) as i64,
                    request_head.as_bytes(),
                    response_head.as_bytes(),
                ])
                .unwrap();
            if fts {
                tx.prepare_cached("INSERT INTO url_fts (rowid, url) VALUES (?1, ?2)")
                    .unwrap()
                    .execute(rusqlite::params![
                        tx.last_insert_rowid(),
                        format!("{scheme}://{}{}", r.host, r.path)
                    ])
                    .unwrap();
            }
        }
    }
    tx.commit().unwrap();
}

type Params = Box<dyn Fn(&mut Rng) -> Vec<Value>>;

struct Query {
    name: &'static str,
    sql: String,
    params: Params,
}

const COLS: &str = "e.id, e.started_at, e.method, e.scheme, e.host, e.port, e.path, e.status, e.mime, e.response_size";

fn select(filter: &str) -> String {
    format!(
        "SELECT {COLS} FROM exchange e {filter} ORDER BY e.started_at DESC, e.id DESC LIMIT {PAGE}"
    )
}

fn queries(rows: u64, fts: bool) -> Vec<Query> {
    let span = rows as i64 * STEP_MS;
    let text = |s: &str| Value::Text(s.to_owned());
    let window = move |rng: &mut Rng| {
        let from = BASE_TIME + rng.below(span as u64 * 9 / 10) as i64;
        vec![Value::Integer(from), Value::Integer(from + span / 20)]
    };
    let q = |name, sql: String, params: Params| Query { name, sql, params };
    let mut list = vec![
        q("first page", select(""), Box::new(|_| vec![])),
        q(
            "deep page (keyset)",
            select("WHERE (e.started_at, e.id) < (?1, ?2)"),
            Box::new(move |rng| {
                let at = BASE_TIME + rng.below(span as u64) as i64;
                vec![Value::Integer(at), Value::Integer(0)]
            }),
        ),
        q(
            "host, busy",
            select("WHERE e.host = ?1"),
            Box::new(move |_| vec![text(&host(0))]),
        ),
        q(
            "host, quiet",
            select("WHERE e.host = ?1"),
            Box::new(move |rng| vec![text(&host(150 + rng.below(50)))]),
        ),
        q(
            "host, absent",
            select("WHERE e.host = ?1"),
            Box::new(move |_| vec![text("absent.example.test")]),
        ),
        q(
            "method, common",
            select("WHERE e.method = ?1"),
            Box::new(move |_| vec![text("GET")]),
        ),
        q(
            "method, rare",
            select("WHERE e.method = ?1"),
            Box::new(move |_| vec![text("HEAD")]),
        ),
        q(
            "status 200",
            select("WHERE e.status = ?1"),
            Box::new(|_| vec![Value::Integer(200)]),
        ),
        q(
            "status 500",
            select("WHERE e.status = ?1"),
            Box::new(|_| vec![Value::Integer(500)]),
        ),
        q(
            "time range",
            select("WHERE e.started_at >= ?1 AND e.started_at < ?2"),
            Box::new(window),
        ),
        q(
            "combined host+method+status+time",
            select(
                "WHERE e.started_at >= ?1 AND e.started_at < ?2 AND e.host = ?3 AND e.method = ?4 AND e.status = ?5",
            ),
            Box::new(move |rng| {
                let mut p = window(rng);
                p.extend([
                    text(&host(rng.below(20))),
                    text("POST"),
                    Value::Integer(401),
                ]);
                p
            }),
        ),
        q(
            "path prefix",
            select("WHERE e.path >= ?1 AND e.path < ?2"),
            Box::new(move |rng| {
                let seg = SEGMENTS[rng.below(24) as usize];
                vec![text(&format!("/{seg}/")), text(&format!("/{seg}0"))]
            }),
        ),
    ];
    for (name, needle) in [
        ("substring, common (LIKE)", "users"),
        ("substring, rare (LIKE)", "zzneedle"),
        ("substring, absent (LIKE)", "qqqabsent"),
    ] {
        list.push(q(
            name,
            select("WHERE instr(e.path, ?1) > 0"),
            Box::new(move |_| vec![text(needle)]),
        ));
    }
    if fts {
        for (name, needle) in [
            ("substring, common (trigram)", "users"),
            ("substring, rare (trigram)", "zzneedle"),
            ("substring, absent (trigram)", "qqqabsent"),
        ] {
            list.push(q(
                name,
                format!(
                    "SELECT {COLS} FROM url_fts f JOIN exchange e ON e.id = f.rowid
                     WHERE url_fts MATCH ?1 ORDER BY f.rowid DESC LIMIT {PAGE}"
                ),
                Box::new(move |_| vec![text(&format!("\"{needle}\""))]),
            ));
        }
        list.push(q(
            "substring+host+status (trigram)",
            format!(
                "SELECT {COLS} FROM url_fts f JOIN exchange e ON e.id = f.rowid
                 WHERE url_fts MATCH ?1 AND e.host = ?2 AND e.status = ?3
                 ORDER BY f.rowid DESC LIMIT {PAGE}"
            ),
            Box::new(move |_| vec![text("\"orders\""), text(&host(1)), Value::Integer(404)]),
        ));
    }
    list
}

fn run(db: &Connection, query: &Query, rng: &mut Rng) -> (Duration, usize) {
    let params = (query.params)(rng);
    let start = Instant::now();
    let mut stmt = db.prepare_cached(&query.sql).unwrap();
    let mut found = stmt.query(params_from_iter(params)).unwrap();
    let mut n = 0;
    while let Some(r) = found.next().unwrap() {
        let _: i64 = r.get(0).unwrap();
        n += 1;
    }
    (start.elapsed(), n)
}

fn percentile(sorted: &[Duration], p: f64) -> f64 {
    let i = ((sorted.len() as f64 * p).ceil() as usize).clamp(1, sorted.len()) - 1;
    sorted[i].as_secs_f64() * 1000.0
}

fn status_kib(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rows: u64 = args
        .first()
        .and_then(|a| a.parse().ok())
        .expect("usage: <rows> [variant...]");
    let wanted = &args[1.min(args.len())..];
    println!("sqlite {}  rows {rows}  page {PAGE}", rusqlite::version());

    for (name, indexes, fts) in VARIANTS {
        if !wanted.is_empty() && !wanted.iter().any(|w| w == name) {
            continue;
        }
        let dir =
            tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR").to_owned() + "/../../target").unwrap();
        let path = dir.path().join("history.db");
        let mut db = open(&path);
        db.execute_batch(TABLE).unwrap();
        db.execute_batch(indexes).unwrap();
        if fts {
            db.execute_batch(FTS).unwrap();
        }
        let mut rng = Rng(0x5eed_cafe_f00d_1234);
        let start = Instant::now();
        let mut done = 0;
        while done < rows {
            let n = 1000.min(rows - done);
            insert(&mut db, &mut rng, done, n, fts);
            done += n;
        }
        let load = start.elapsed();
        db.execute_batch("PRAGMA optimize; PRAGMA wal_checkpoint(TRUNCATE);")
            .unwrap();
        let size = std::fs::metadata(&path).unwrap().len();

        println!("\n## variant: {name}");
        println!(
            "bulk insert (1000/tx): {:.0} rows/s; database {:.1} MiB ({:.0} B/row)",
            rows as f64 / load.as_secs_f64(),
            size as f64 / 1048576.0,
            size as f64 / rows as f64
        );
        // One transaction per exchange, as live capture would do.
        let singles = 2000;
        let start = Instant::now();
        for i in 0..singles {
            insert(&mut db, &mut rng, rows + i, 1, fts);
        }
        println!(
            "single-row commits: {:.0} rows/s",
            singles as f64 / start.elapsed().as_secs_f64()
        );

        println!("\n| query | n | rows | p50 ms | p95 ms | p99 ms |\n|---|---|---|---|---|---|");
        let reader = open(&path);
        let list = queries(rows, fts);
        let mut qrng = Rng(42);
        for query in &list {
            run(&reader, query, &mut qrng);
            let mut times = Vec::new();
            let mut found = 0;
            let budget = Instant::now();
            while times.len() < 300
                && (times.len() < 20 || budget.elapsed() < Duration::from_secs(8))
            {
                let (t, n) = run(&reader, query, &mut qrng);
                times.push(t);
                found = n;
            }
            times.sort();
            println!(
                "| {} | {} | {} | {:.2} | {:.2} | {:.2} |",
                query.name,
                times.len(),
                found,
                percentile(&times, 0.50),
                percentile(&times, 0.95),
                percentile(&times, 0.99)
            );
        }

        // Three readers cycle the indexed queries while one writer commits batches of 20.
        let stop = Arc::new(AtomicBool::new(false));
        let written = Arc::new(AtomicU64::new(0));
        let writer = {
            let (stop, written, path) = (stop.clone(), written.clone(), path.clone());
            std::thread::spawn(move || {
                let mut db = open(&path);
                let mut rng = Rng(7);
                let mut at = rows + singles;
                while !stop.load(Ordering::Relaxed) {
                    insert(&mut db, &mut rng, at, 20, fts);
                    at += 20;
                    written.fetch_add(20, Ordering::Relaxed);
                }
            })
        };
        let readers: Vec<_> = (0..3u64)
            .map(|t| {
                let path = path.clone();
                std::thread::spawn(move || {
                    let db = open(&path);
                    let list = queries(rows, fts);
                    // Scans without a usable index are reported above, not mixed in here.
                    let mix: Vec<&Query> = list
                        .iter()
                        .filter(|q| !q.name.ends_with("(LIKE)"))
                        .collect();
                    let mut rng = Rng(100 + t);
                    let mut times = Vec::new();
                    let start = Instant::now();
                    while start.elapsed() < Duration::from_secs(10) {
                        let q = mix[rng.below(mix.len() as u64) as usize];
                        times.push(run(&db, q, &mut rng).0);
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
        println!(
            "process peak RSS so far: {:.0} MiB",
            status_kib("VmHWM:") as f64 / 1024.0
        );
    }
}
