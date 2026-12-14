# SEC-1 final independent review

Target: `5a1a2cc` (`feat/wp2-foundation`, parent `a3d2af2`), reviewed 2026-12-09,
read-only. **Outcome: CONDITIONAL PASS.** No authorisation bypass was found. The
findings below were left for a closure work package, whose results are in
[SEC-1.md](../../security/SEC-1.md#closure-of-the-final-review).

## Method and independence

- Claude read the whole diff (35 files) and every critical path (lease, socket
  gate, revocation order, queue, DNS, redirects, store lock) and ran the offline
  checks: formatting, Clippy, the workspace tests, boundary, skill, guard and
  network-namespace checks.
- `agy` reviewed the same commit read-only through `scripts/agy-delegate.sh`, in a
  fresh conversation (`7f4bdad9-47aa-472d-9485-a31df3bd905f`) that did not write
  the production code. **Limits:** it had no terminal, so it ran nothing; an
  earlier `agy` conversation wrote `aegis-scope/tests/lease.rs`, so that one test
  file had no reviewer apart from that tool and Claude. Claude re-checked the
  agy claims it relied on against the source.
- Not run, because they need the network: `npm ci`, `cargo audit`, `npm audit`.
  CI on `5a1a2cc` (run 48143122469) passed them.
- The fixes made after the second `agy` review are in the same commit, so Git
  cannot separate them; they were identified from SEC-1.md and all four reviewed
  (the 10 ms change pause, the boundary-script `without_tests` rule, the deletion
  mutant, the documentation corrections).

## Findings

| ID | Severity | Finding | Status |
|---|---|---|---|
| F1 | Low (agy: Medium) | `Authority::new` and `Scope::leased` were public; the text rule was evaded by aliases | **Closed**: `aegis-lease` crate, `Grant`, graph rule, `scripts/test-forgery.sh` |
| F2 | Low | `resolve` retried once and could return `Revoked` from a born-stale lease; SEC-1.md said such requests may proceed | **Closed**: immediate fail-closed, no retry; document corrected; deterministic test |
| F3 | Low | The data-directory lock is advisory `flock`: weak on network filesystems; two racing creators of `lock` can get `Io` instead of `InUse` (fails closed); no `O_NOFOLLOW` | **Open**, tracked in [KNOWN_GAPS](../../security/KNOWN_GAPS.md) |
| F4 | Low | No test drove the real engine into an in-flight `Egress::send` | **Closed**: `aegis-core/tests/engine_revocation.rs` |
| F5 | Info | The rate limiter is keyed by host only, so one project's slow rate delays another's requests to the same host | **Open**, tracked |
| F6 | Info | A `Revoked` result drops the earlier redirect hops; `timeout_secs` is read once per `send` | **Open**, tracked; a WP-3 history recorder must record the attempt first |
| F7 | Info | The regression test asserts only `is_err()` | **Open** by owner's rule (unchanged); case 1 asserts more |
| F8 | Info | `accept-runtime.txt` cites `aegis-window.png`, which is not in the repository | **Closed by correction**: the screenshot cannot be recovered, see [the evidence note](sec1/README.md) |

Existing items classified by the review:

| Item | Affects authorisation | Exploitable now | Blocks SEC-1 | Backlog |
|---|---|---|---|---|
| Policy reads block async worker threads | No (latency) | No | No | Yes: [decision record](../../security/SEC-1-POLICY-READS.md) |
| Post-second-review fixes had no independent review | Could in theory | No bypass found | No | Closed for those four changes |
| `RUSTSEC-2026-0543` (`chrono` unmaintained) | No | No (`chrono` is not compiled) | No | Yes, stays a warning |

## Documented limitations confirmed as limitations, not defects

Bytes already in the kernel; a lookup already running; edits made outside the
engine; textual boundary rules (now a second layer, see F1); tunnels and upgrades
needing the gated stream; earlier redirect hops not reported on `Revoked` (F6).
