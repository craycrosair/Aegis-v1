#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 The Aegis Authors
# SPDX-License-Identifier: Apache-2.0
"""Architecture boundary checks (docs/ARCHITECTURE.md §2; AC-09, S-02, SR-09).

Clippy enforces the socket bans (clippy.toml). This checks what Clippy cannot:
the crate dependency graph, which crate may use which network or database
library, attempts to switch the bans off, and replaced TLS verification.

Usage: check-boundaries.py [workspace-root]
"""

import json
import pathlib
import re
import subprocess
import sys

# Internal dependencies each crate may have. Adding a crate means adding a row.
ALLOWED = {
    "aegis-model": set(),
    "aegis-lease": set(),
    "aegis-scope": {"aegis-model"},
    "aegis-ipc": {"aegis-model"},
    "aegis-store": {"aegis-model"},
    "aegis-net": {"aegis-model", "aegis-scope"},
    "aegis-http": set(),
    "aegis-ca": set(),
    "aegis-mcp": {"aegis-model", "aegis-ipc"},
    "aegis-proxy": {"aegis-model", "aegis-scope", "aegis-net", "aegis-http", "aegis-ca"},
    "aegis-browser": {"aegis-model"},
    # The operator's own agents in a bubblewrap sandbox, over ACP (ADR-0043).
    "aegis-agenthost": set(),
    # Standalone out-of-band callback server; depends on no workspace crate.
    "aegis-oob": set(),
    # Aelo's model client: pure request building and parsing, no I/O. The
    # engine gives it a transport that goes through aegis-net.
    "aegis-ai": {"aegis-model"},
    # The redaction boundary (ADR-0042): pure text in, text out, no I/O.
    "aegis-redact": set(),
    "aegis-core": {
        "aegis-model", "aegis-net", "aegis-scope", "aegis-store", "aegis-proxy", "aegis-ca",
        "aegis-http", "aegis-browser", "aegis-ai", "aegis-redact", "aegis-agenthost",
    },
    "aegis-desktop": {"aegis-core", "aegis-ipc", "aegis-model"},
}

# Direct external dependencies of each crate. A list of what is allowed, so that
# a network library nobody thought to ban still needs a reviewed change here.
EXTERNAL = {
    "aegis-ca": "argon2 chacha20poly1305 rand_core rcgen rustix secret-service serde serde_json"
    " sha2 tempfile thiserror time tokio tracing x509-parser zeroize",
    "aegis-browser": "tempfile thiserror tracing",
    "aegis-agenthost": "rustix serde_json tempfile thiserror tokio tracing",
    "aegis-oob": "hmac rcgen rustls serde serde_json sha2 thiserror tokio tokio-rustls tracing"
    " tracing-subscriber uuid",
    "aegis-ai": "serde_json thiserror tokio",
    # regex: linear-time token patterns; proptest: adversarial tests only.
    "aegis-redact": "aho-corasick proptest regex",
    # base64, quick-xml: HAR and Burp XML import/export (pure codecs and a
    # pull parser that never expands DTD entities; no I/O of their own).
    "aegis-core": "base64 hmac quick-xml serde serde_json sha2 tempfile tokio tracing",
    # gtk: the native file chooser for exports and imports, shown from Rust on
    # the main thread (no Tauri plugin); the same gtk crate Tauri runs on.
    "aegis-desktop": "gtk rustix serde_json tauri tauri-build tempfile thiserror tokio"
    " tracing tracing-subscriber",
    "aegis-http": "brotli-decompressor flate2 proptest thiserror tokio",
    "aegis-ipc": "serde serde_json thiserror tokio",
    "aegis-mcp": "rmcp rustix serde_json tempfile tokio tracing tracing-subscriber",
    "aegis-lease": "thiserror",
    "aegis-model": "serde serde_json ts-rs",
    "aegis-net": "http-body-util hyper hyper-util rcgen rustls rustls-native-certs"
    " thiserror tokio tokio-rustls tokio-util tracing zeroize",
    # regex: match-and-replace rules (pure text, size-limited when compiled).
    "aegis-proxy": "bytes h2 http regex rustls sha2 tempfile thiserror tokio tokio-rustls"
    " tokio-util tracing",
    "aegis-scope": "idna ipnet proptest psl thiserror",
    "aegis-store": "rusqlite sha2 tempfile thiserror uuid",
}

# What a crate may use in its tests and nowhere else. The engine's tests need a
# server that speaks HTTP/2 over TLS, because that is what most sites a browser
# records are (E-1); the engine itself still reaches a network only through
# aegis-net.
TEST_EXTERNAL = {
    "aegis-core": "bytes h2 http rustls tokio-rustls",
}

# SEC-1: only the engine may create permission to send. Rust has no friend
# crates, so the boundary is reachability: a crate can name `aegis-lease` (the
# only place an `Authority` or a `Grant` can be made) only if its own manifest
# lists it, whatever else is in the build. This reads Cargo's metadata, so no
# alias, macro or re-export gets round it. `aegis-scope` holds the opaque lease
# and `aegis-core` is the engine; `aegis-net` may use it in tests, as a stand-in
# for the engine, and nowhere else.
LEASE = "aegis-lease"
MINTERS = {"aegis-scope", "aegis-core"}
TEST_MINTERS = {"aegis-net", "aegis-proxy"}

# Belong to later work packages.
NOT_YET = {"aegis-policy"}

# Only the named crates may depend on these directly. The CA issues
# certificates; the proxy terminates the browser's TLS with them.
OWNED = {
    **dict.fromkeys(
        ["http-body-util", "hyper", "hyper-util", "rustls-native-certs"],
        {"aegis-net"},
    ),
    # aegis-ca issues certificates; aegis-oob self-signs the callback
    # server's wildcard certificate (ADR-0037), a standalone binary off the
    # product's egress path.
    "rcgen": {"aegis-net", "aegis-ca", "aegis-oob"},
    # HTTP/2 framing, to the browser and to in-scope servers through
    # connections that aegis-net opened. It never opens a socket itself.
    "h2": {"aegis-proxy"},
    # aegis-oob terminates TLS for its own HTTPS callback listener (ADR-0037).
    "rustls": {"aegis-net", "aegis-proxy", "aegis-oob"},
    "tokio-rustls": {"aegis-net", "aegis-proxy", "aegis-oob"},
    "secret-service": {"aegis-ca"},
    "rusqlite": {"aegis-store"},
}

# Other ways to reach a network or a database, allowed nowhere.
NEVER = {
    # HTTP clients and servers
    "attohttpc", "awc", "axum", "curl", "hudsucker", "isahc", "reqwest",
    "surf", "ureq", "warp",
    # Sockets below the standard library, and other resolvers
    "hickory-resolver", "libc", "mio", "nix", "quinn", "socket2",
    # TLS stacks that are not the one aegis-net configures
    "native-tls", "openssl",
    # Other database layers
    "diesel", "libsqlite3-sys", "sea-orm", "sqlite", "sqlx",
}

# The only files that may switch the bans off: the outbound dialler, the
# proxy's listener (127.0.0.1 only, ADR-0016), one that runs the program it is
# testing, and tests that need loopback servers to drive the real engine or
# proxy through the real egress layer (SEC-1 F4). The product files bind
# 127.0.0.1 only. The exception is the standalone out-of-band callback server
# (ADR-0037): a separate binary, off by default, whose whole purpose is to bind
# DNS/HTTP/HTTPS listeners for interactions, so it is not on the product's
# egress path; its loopback test drives it as a client. The desktop's renderer
# choice (F-04) replaces its own process with the same binary and arguments,
# once, before any thread starts; it runs no other program.
BAN_LIFTED = {
    "apps/desktop/src-tauri/src/renderer.rs",
    # ADR-0043: starts the operator's chosen agent inside bubblewrap, nowhere else.
    "crates/aegis-agenthost/src/sandbox.rs",
    # Test only: listens on host loopback to show the sandboxed agent cannot reach it.
    "crates/aegis-agenthost/tests/sandbox.rs",
    "crates/aegis-browser/src/run.rs",
    "crates/aegis-core/tests/ai.rs",
    "crates/aegis-core/tests/engine_revocation.rs",
    "crates/aegis-core/tests/engine_tools.rs",
    "crates/aegis-core/tests/live.rs",
    "crates/aegis-mcp/tests/protocol.rs",
    "crates/aegis-net/src/dial.rs",
    "crates/aegis-net/tests/support/mod.rs",
    "crates/aegis-oob/src/server.rs",
    "crates/aegis-oob/tests/loopback.rs",
    "crates/aegis-proxy/src/listener.rs",
    "crates/aegis-proxy/tests/support/mod.rs",
}

# Opening a tunnel the scope did not admit belongs to the proxy, which does it
# only for its own loopback clients' out-of-scope traffic (ADR-0012).
PASSTHROUGH = re.compile(r"\bpassthrough\s*\(")
PASSTHROUGH_HOMES = {
    "crates/aegis-proxy/src/tunnel.rs",
    "crates/aegis-scope/src/lib.rs",
}

# Starting an agent belongs to the engine's agent sessions, which build every
# launch from the catalogue (ADR-0043); the crate's own tests drive it too.
AGENT_LAUNCH = re.compile(r"\bSession\s*::\s*start\b|\bsandbox\s*::\s*spawn\b")
AGENT_LAUNCH_HOMES = {
    "crates/aegis-agenthost/src/session.rs",
    "crates/aegis-agenthost/src/sandbox.rs",
    "crates/aegis-core/src/ai/hosted.rs",
    "crates/aegis-agenthost/tests/sandbox.rs",
}

# Building upstream proxy routes belongs to aegis-net and to the engine module
# that reads them from the project's stored settings (ADR-0044): no other code
# may choose where target traffic is relayed.
ROUTE_BUILDING = re.compile(r"\bfrom_settings\s*\(")
ROUTE_HOMES = {
    "crates/aegis-core/src/upstream.rs",
    "crates/aegis-net/src/upstream.rs",
}

# Mentioning any of these in workspace code is how the bans get switched off, so
# none may appear at all, however the attribute is spelled.
BYPASS = re.compile(
    r"disallowed_(?:methods|types)"
    r"|clippy\s*::\s*(?:all|style|restriction)\b"
    r"|(?:allow|expect)\s*\([^)]*\bwarnings\b"
)

# Compiles code from files this scan does not see.
HIDDEN_SOURCE = re.compile(r"#\s*!?\s*\[\s*path\s*=|\binclude\s*!")

# Replacing certificate verification, anywhere (SR-09).
TLS_WEAKENING = re.compile(
    r"\bdangerous\s*\(|ServerCertVerifier|with_custom_certificate_verifier"
    r"|set_certificate_verifier|danger_accept"
)


# Second layer, by text. The crate boundary above is the real one; this catches
# a stray use inside a crate that is allowed to depend on `aegis-lease`. Permission
# to send is a lease from the engine's authority, and every change to a project
# revokes it: a second source of leases would escape that.
#
# Attaching a grant to rules, and being a `Policy`, belong to one file.
GRANTS = "crates/aegis-core/src/policy.rs"
GRANTING = re.compile(
    r"\.leased\(|\bimpl\b[^{;]*\bPolicy\s+for\b|Scope::leased|\.grant\(|read_under_lease"
)
# Naming an authority belongs to the engine and to the crate that defines it.
# `aegis-scope` may name the crate (it carries the lease and takes a `Grant`) but
# never an `Authority`.
MINTING = re.compile(r"\bAuthority\b")
MINT_HOMES = {
    "crates/aegis-core/src/lib.rs",
    "crates/aegis-core/src/policy.rs",
    "crates/aegis-lease/src/lib.rs",
}
CRATE_NAMING = re.compile(r"\baegis_lease\b")
CRATE_HOMES = MINT_HOMES | {"crates/aegis-scope/src/lib.rs"}


def without_tests(text: str) -> str:
    """The code before its trailing `#[cfg(test)]` module, comments removed."""
    code, _, module = text.partition("\n#[cfg(test)]\nmod ")
    # Formatted code indents everything inside the module, so anything else at
    # the margin comes after it and must be scanned too.
    if any(line and line[0] not in " }" for line in module.split("\n")[1:]):
        code = text
    return re.sub(r"^\s*//.*$", "", code, flags=re.M)


def main() -> int:
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    metadata = json.loads(
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1", "--no-deps"],
            cwd=root, check=True, capture_output=True, text=True,
        ).stdout
    )
    problems = []
    members = {package["name"]: package for package in metadata["packages"]}

    for name, package in sorted(members.items()):
        if name in NOT_YET:
            problems.append(f"{name}: belongs to a later work package")
        if name not in ALLOWED:
            problems.append(f"{name}: not listed in the boundary table")
        for dependency in package["dependencies"]:
            target = dependency["name"]
            if target == LEASE:
                allowed = MINTERS | (TEST_MINTERS if dependency["kind"] == "dev" else set())
                if name not in allowed:
                    problems.append(
                        f"{name}: may not depend on {LEASE} "
                        f"(only the engine may create permission to send)"
                    )
                continue
            internal = target in members or target.startswith("aegis-")
            if internal and target not in ALLOWED.get(name, set()):
                problems.append(f"{name}: may not depend on {target}")
            for_tests = (
                dependency["kind"] == "dev" and target in TEST_EXTERNAL.get(name, "").split()
            )
            if for_tests:
                continue
            if not internal and target not in EXTERNAL.get(name, "").split():
                problems.append(f"{name}: {target} is not a listed dependency")
            if target in NEVER:
                problems.append(f"{name}: direct dependency on {target} is not allowed")
            if target in OWNED and name not in OWNED[target]:
                owners = ", ".join(sorted(OWNED[target]))
                problems.append(f"{name}: only {owners} may depend on {target}")
            if target == "rustix" and "net" in dependency["features"]:
                problems.append(f"{name}: rustix sockets are not allowed")

        manifest = pathlib.Path(package["manifest_path"])
        if not re.search(r"^\[lints\]\s*\nworkspace\s*=\s*true", manifest.read_text(), re.M):
            problems.append(f"{name}: must inherit workspace lints")
        for source in sorted(manifest.parent.rglob("*.rs")):
            if "target" in source.relative_to(manifest.parent).parts:
                continue
            relative = source.relative_to(root).as_posix()
            text = source.read_text()
            if BYPASS.search(text) and relative not in BAN_LIFTED:
                problems.append(f"{relative}: disables the socket bans")
            parts = source.relative_to(manifest.parent).parts
            if parts[0] == "src":
                code = without_tests(text)
                homes_of_attaching = {GRANTS, "crates/aegis-lease/src/lib.rs"}
                if relative not in homes_of_attaching and GRANTING.search(code):
                    problems.append(f"{relative}: only {GRANTS} may grant permission to send")
                if relative not in MINT_HOMES and MINTING.search(code):
                    problems.append(f"{relative}: may not create or name permission to send")
                if relative not in CRATE_HOMES and CRATE_NAMING.search(code):
                    problems.append(f"{relative}: may not create or name permission to send")
                if relative not in PASSTHROUGH_HOMES and PASSTHROUGH.search(code):
                    problems.append(f"{relative}: may not open an unscoped tunnel")
                if relative not in AGENT_LAUNCH_HOMES and AGENT_LAUNCH.search(text):
                    problems.append(f"{relative}: may not start an agent")
                if relative not in ROUTE_HOMES and ROUTE_BUILDING.search(code):
                    problems.append(f"{relative}: may not build upstream proxy routes")
            if HIDDEN_SOURCE.search(text):
                problems.append(f"{relative}: compiles source from elsewhere")
            if TLS_WEAKENING.search(text):
                problems.append(f"{relative}: replaces TLS certificate verification")
        for nested in manifest.parent.rglob("*clippy.toml"):
            problems.append(f"{nested.relative_to(root)}: would override the root bans")

    skipped = {"target", "node_modules", "fuzz"}
    for config in sorted(root.rglob(".cargo/config*")):
        if skipped & set(config.relative_to(root).parts):
            continue
        problems.append(f"{config.relative_to(root)}: could override lint levels")

    if problems:
        print("boundary check FAILED:", *problems, sep="\n  - ", file=sys.stderr)
        return 1
    print(f"boundary check passed: {len(members)} workspace crates")
    return 0


if __name__ == "__main__":
    sys.exit(main())
