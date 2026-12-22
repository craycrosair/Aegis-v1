#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
"""Targeted mutation check: weaken one security rule at a time in a throwaway
copy of the repository and require the scope, network, engine or store tests to
fail.

Slow (a rebuild per mutant) and not part of CI. See
docs/engineering/MUTATION_TESTING.md.

Usage: mutate-security.py [substring of a mutant name ...]
"""

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
SCOPE, NET = "crates/aegis-scope/src/", "crates/aegis-net/src/"
LEASE = "crates/aegis-lease/src/"
CORE, STORE = "crates/aegis-core/src/", "crates/aegis-store/src/"

# (name, file, original text, weakened text). The original must occur once.
MUTANTS = [
    ("excludes ignored", SCOPE + "lib.rs", "if self.rules_with(RuleAction::Exclude).any(|r| r.excludes(to)) {", "if false {"),
    ("any rule may allow private", SCOPE + "lib.rs", ".all(|r| r.input.allow_private);", ".any(|r| r.input.allow_private);"),
    ("private needs no permission", SCOPE + "lib.rs", "if class.needs_allow_private() && !self.allow_private {", "if false {"),
    ("forbidden classes accepted", SCOPE + "lib.rs", "if class.never_allowed() {", "if false {"),
    ("address excludes ignored", SCOPE + "lib.rs", "return Err(Denied::ExcludedAddress(ip));", ""),
    ("own listener reachable", SCOPE + "lib.rs", "return Err(Denied::OwnListener(ip));", ""),
    ("IP literal may resolve elsewhere", SCOPE + "lib.rs", "return Err(Denied::AddressMismatch(ip));", ""),
    ("mapped answers not unwrapped", SCOPE + "lib.rs", "let ip = raw.to_canonical();", "let ip = raw;"),
    ("only first address checked", SCOPE + "lib.rs", "for &raw in resolved {", "for &raw in resolved.iter().take(1) {"),
    ("subdomain boundary dropped", SCOPE + "rules.rs", ".is_some_and(|front| front.ends_with('.')),", ".is_some(),"),
    ("include ignores ambiguous path", SCOPE + "rules.rs", "path_is_canonical(to.path()) && under(to.path(), prefix)", "under(to.path(), prefix)"),
    ("exclude ignores ambiguous path", SCOPE + "rules.rs", "!path_is_canonical(to.path())\n                    || under(", "under("),
    ("path prefix without boundary", SCOPE + "rules.rs", "|| path.as_bytes()[prefix.len()] == b'/')", "|| true)"),
    ("huge include ranges accepted", SCOPE + "rules.rs", "input.action == RuleAction::Include && net.prefix_len() < minimum", "false"),
    ("backslash accepted", SCOPE + "destination.rs", "|| c == '\\\\')", ")"),
    ("userinfo accepted", SCOPE + "destination.rs", "return Err(ParseError::Userinfo);", ""),
    ("mapped literal accepted", SCOPE + "destination.rs", "return Err(ParseError::MappedAddress);", ""),
    ("redirect URL length unbounded", SCOPE + "destination.rs", "if next.url().len() > MAX_URL_BYTES {", "if false {"),
    ("carrier NAT treated as public", SCOPE + "address.rs", " | (100, 64..=127, _)", ""),
    ("translated IPv6 not unwrapped", SCOPE + "address.rs", "if let Some(v4) = embedded_ipv4(ip.into()) {\n        return classify_v4(v4);\n    }", ""),
    ("final decision uses the queued scope", NET + "lib.rs", "let (scope, settings, lease) = current(policy).await?;\n            let target", "let (_, settings, lease) = current(policy).await?;\n            let target"),
    ("invalid limits accepted", NET + "lib.rs", "if !settings.is_valid() {", "if false {"),
    ("redirect limit ignored", NET + "lib.rs", "if hops.len() > usize::from(settings.max_redirects) {", "if hops.len() > 1000 {"),
    ("body size unbounded", NET + "lib.rs", "if data.len() > room {", "if false {"),
    ("time limit ignored", NET + "lib.rs", "tokio::time::timeout(deadline, ", "tokio::time::timeout(deadline * 1000, "),
    ("connection cap removed", NET + "lib.rs", "const MAX_CONNECTIONS: usize = 20;", "const MAX_CONNECTIONS: usize = 100_000;"),
    ("rate limit removed", NET + "limit.rs", "Some(&at) if at > now => at,", "Some(&at) if false => at,"),
    ("TLS name not the URL host", NET + "tls.rs", "ServerName::try_from(name.clone())", "ServerName::try_from(\"localhost\")"),
    ("TLS resumption allowed", NET + "tls.rs", "config.resumption = Resumption::disabled();", ""),
    ("peer address not verified", NET + "dial.rs", "if (peer.ip().to_canonical(), peer.port()) != (address.ip(), address.port()) {", "if false {"),
    # D1: policy reads on the blocking pool.
    ("policy read place returned before the task ends", CORE + "policy.rs", "let _place = place;", "drop(place);"),
    ("policy read bound ignored", CORE + "policy.rs", "    let place = gate\n        .clone()\n        .acquire_owned()", "    let place = Arc::new(Semaphore::new(1))\n        .acquire_owned()"),
    ("policy read uses a gate of its own", CORE + "policy.rs", "let gate = inner.policy_reads.clone();", "let gate = Arc::new(Semaphore::new(MAX_POLICY_READS));"),
    ("cancellation ignored while the policy is read", NET + "lib.rs", "            () = cancel.cancelled() => return Err(NetError::Cancelled),\n            read = current(policy) => read?,", "            read = current(policy) => read?,"),
    # SEC-1: revocation.
    ("lease never checked", LEASE + "lib.rs", "if self.epoch != Some(state.epoch) {", "if self.epoch.is_none() && state.epoch == u64::MAX {"),
    ("lease taken during a change is good", LEASE + "lib.rs", "epoch: (state.changing == 0).then_some(state.epoch),", "epoch: Some(state.epoch),"),
    ("revocation wakes nobody", LEASE + "lib.rs", "woken.into_values().for_each(Waker::wake);", "std::mem::forget(woken);"),
    # `aegis-net` cannot even name an `Authority` (F1), so the weakness has to be put
    # where one can be named: a scope made without a lease gets an unrevoked one.
    ("unleased scope may send", SCOPE + "lib.rs", "rules: rules::compile_all(rules)?,\n            lease: None,", "rules: rules::compile_all(rules)?,\n            lease: Some(aegis_lease::Authority::new().lease()),"),
    ("refused lookup reports success", NET + "lib.rs", "Err(_) => Err(NetError::Revoked),\n        }\n    }\n\n    /// Connects", "Err(_) => Ok(Vec::new()),\n        }\n    }\n\n    /// Connects"),
    ("connect not gated", NET + "dial.rs", "let attempt = guarded(lease, TcpStream::connect(address));", "let attempt = async { Ok::<_, aegis_scope::Revoked>(TcpStream::connect(address).await) };"),
    ("socket writes not gated", NET + "guard.rs", "self.poll_leased(|inner| inner.poll_write(context, data))", "Pin::new(&mut self.inner).poll_write(context, data)"),
    ("socket reads not gated", NET + "guard.rs", "self.poll_leased(|inner| inner.poll_read(context, buffer))", "Pin::new(&mut self.inner).poll_read(context, buffer)"),
    ("lookup started without the lease", NET + "guard.rs", "match lease.run(|| future.as_mut().poll(context)) {\n            Ok(poll) => poll.map(Ok),", "match Ok::<_, Revoked>(future.as_mut().poll(context)) {\n            Ok(poll) => poll.map(Ok),"),
    ("hop not stopped on revocation", NET + "lib.rs", "() = lease.revoked() => Err(NetError::Revoked),", "() = std::future::pending::<()>() => Err(NetError::Revoked),"),
    ("result of a revoked hop kept", NET + "lib.rs", "if lease.is_current() {\n        outcome", "if lease.is_current() || outcome.is_ok() {\n        outcome"),
    ("adding a rule does not revoke", CORE + "lib.rs", "self.inner()?.changing(id, || {\n                let db = self.db(id)?;", "(|_: &ProjectId, write: &dyn Fn() -> Result<ProjectDetail>| write())(id, &|| {\n                let db = self.db(id)?;"),
    ("removing a rule does not revoke", CORE + "lib.rs", "self.inner()?.changing(id, || {\n                self.db(id)?.remove_rule", "(|_: &ProjectId, write: &dyn Fn() -> Result<ProjectDetail>| write())(id, &|| {\n                self.db(id)?.remove_rule"),
    ("deleting does not revoke", CORE + "lib.rs", "let result = inner.changing(id, || {\n            inner.forget(id);", "let result = (|_: &ProjectId, write: &dyn Fn() -> Result<()>| write())(id, &|| {\n            inner.forget(id);"),
    ("requests spin during a change", NET + "lib.rs", "tokio::time::sleep(CHANGE_PAUSE).await;", "tokio::task::yield_now().await;"),
    ("permission writes overlap", CORE + "lib.rs", "let _one_at_a_time = self.writes.lock().unwrap_or_else(PoisonError::into_inner);", ""),
    ("queued wait ignores a change", NET + "lib.rs", "() = early.revoked() => {", "() = std::future::pending::<()>() => {"),
    ("archiving does not revoke", CORE + "lib.rs", "let result = inner.changing(id, || {\n            let result = inner.store.set_archived", "let result = (|_: &ProjectId, write: &dyn Fn() -> Result<()>| write())(id, &|| {\n            let result = inner.store.set_archived"),
    ("no change revokes anything", CORE + "lib.rs", "let _change = self.authority(id).revoke();", "let _ = id;"),
    ("lease taken after reading", LEASE + "lib.rs", "let grant = self.grant();\n        (read(), grant)", "let value = read();\n        (value, self.grant())"),
    ("a connection takes a route its policy refuses", NET + "lib.rs", "if policy.accepts_route(via.as_deref()) {", "if true {"),
    ("an approved request takes any route", CORE + "policy.rs", "== self.approved.route;", "== self.approved.route || true;"),
    ("a rerouted card can still be approved", CORE + "ai.rs", "routes.route_to(&to) != *route)", "routes.route_to(&to) != *route && false)"),
    ("two processes may share the data", STORE + "store.rs", "Err(fs::TryLockError::WouldBlock) => Err(StoreError::InUse),", "Err(fs::TryLockError::WouldBlock) => Ok(file),"),
]

# Survivors that no test can reach, with the reason. Anything else is a gap.
ACCEPTED = {
    "peer address not verified": "defence in depth: a test cannot make the kernel report another peer",
    "deleting does not revoke": "only an archived project can be deleted; archiving revoked everything and no lease can be taken since",
}


def tests(work: pathlib.Path, target: str) -> tuple[bool, bool]:
    """(compiled, passed)."""
    env = {**os.environ, "CARGO_TARGET_DIR": target}
    base = ["cargo", "test", "-q", "--locked"]
    for crate in ("aegis-lease", "aegis-scope", "aegis-net", "aegis-core", "aegis-store"):
        base += ["-p", crate]
    if subprocess.run([*base, "--no-run"], cwd=work, env=env, capture_output=True).returncode:
        return False, False
    try:
        run = subprocess.run(base, cwd=work, env=env, capture_output=True, timeout=300)
    except subprocess.TimeoutExpired:
        return True, False
    return True, run.returncode == 0


def main() -> int:
    wanted = sys.argv[1:]
    chosen = [m for m in MUTANTS if not wanted or any(w in m[0] for w in wanted)]
    files = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        cwd=REPO, check=True, capture_output=True, text=True,
    ).stdout.split("\0")
    target = os.environ.get("CARGO_TARGET_DIR", str(REPO / "target" / "mutants"))
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        for name in filter(None, files):
            if (REPO / name).is_file():
                (work / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(REPO / name, work / name)
        if tests(work, target) != (True, True):
            print("the unmodified copy does not pass; nothing was measured")
            return 2
        survived = broken = 0
        for name, path, original, weakened in chosen:
            file = work / path
            source = file.read_text()
            if source.count(original) != 1:
                print(f"STALE     {name}: the original text is not there once", flush=True)
                broken += 1
                continue
            file.write_text(source.replace(original, weakened))
            compiled, passed = tests(work, target)
            file.write_text(source)
            verdict = "INVALID" if not compiled else "SURVIVED" if passed else "caught"
            if verdict == "SURVIVED" and name in ACCEPTED:
                verdict = "accepted"
            survived += verdict == "SURVIVED"
            broken += verdict == "INVALID"
            print(f"{verdict:<9} {name}", flush=True)
    print(f"{len(chosen)} mutants, {survived} survived, {broken} invalid or stale")
    return 1 if survived or broken else 0


if __name__ == "__main__":
    sys.exit(main())
