# Aegis 0.12.0: performance

The four performance hypotheses from the 0.11.0 analysis, measured before
anything was changed. Each one says what was measured, the number, and what was
done about it. Nothing here is an estimate.

## How it was measured

- Machine: the cloud build machine, 4 vCPU Intel Xeon at 2.10 GHz, 15 GiB RAM,
  virtual disk. Release build (`--release`). Not the owner's Kali machine, so
  read the numbers as relative.
- Harness: `crates/aegis-store/tests/perf.rs`, ignored by default:

  ```sh
  cargo test --release -p aegis-store --test perf -- --ignored --nocapture
  ```

- Data: browser-sized exchanges (about 600 bytes of request head, a 2 KiB form
  body, a 6 KiB HTML response, each body different so none deduplicate), written
  the way the proxy writes them: the attempt first (`begin_exchange`), then its
  response (`complete_exchange`), each in its own transaction, WAL with
  `synchronous = NORMAL`, full-text index on.

## Results

| Hypothesis | Measured | Decision |
|---|---|---|
| SQLite single-row inserts are slow (about 753/s, against about 11,653/s batched) | 1,054 to 1,244 complete exchanges a second, 0.8 to 0.95 ms each (two runs), bodies and full-text index included | **Not changed.** A browser sends tens of requests a second; Intruder and the scanner are held to the project's rate limit. Batching would delay recording the attempt until a batch commits, and the proxy's rule is that an attempt is on disk before its request is sent (ARCHITECTURE §3.1). Revisit only with a measured stall. |
| History reads slow down as a project grows | First page of 100 with its total over 50,000 exchanges: all traffic 0.47 ms; **proxied traffic only 14.2 ms**; URL contains 4.2 ms; text search 1.4 ms | **Fixed.** HTTP history and the Dashboard read proxied traffic only, every 2 and 4 seconds, and that filter had no index, so each read scanned the whole table. Migration `project_0015` adds `exchange_source (source, tool, started_at)`: **2.16 ms** at 50,000, and it no longer grows with the table. |
| The policy is reloaded on every read | The project's scope read from SQLite: 8.1 to 8.7 µs | **Not changed.** About 1% of one exchange's recording time. Building the `Scope` from the rules after the read was not timed on its own. |
| Agent status is polled every 5 seconds | One IPC call that checks a socket file exists (`BRIDGE_POLL_INTERVAL_MS = 5000` in `App.tsx`) | **Not changed.** Not measurable against the rest of the app. |
| There is no body storage quota | Not a gap: each project keeps at most 2 GiB of bodies (`PROJECT_BODY_CAP`, ADR-0014). Past that an exchange is still recorded with its body marked not stored | **Not changed.** The hypothesis was wrong. |

## Still to measure

- The same harness on the owner's Kali machine, to compare with the cloud.
- End-to-end proxy throughput (browser to proxy to target and back) and the
  latency the proxy adds per request. No number is given for either here
  because neither was measured.
