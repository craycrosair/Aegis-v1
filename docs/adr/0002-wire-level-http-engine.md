# ADR-0002: Own byte-preserving HTTP/1.1 codec

Status: accepted, conditional on prototype P1

## Context

A testing tool must show and send what is really on the wire: header order and
case, duplicates, odd whitespace, conflicting framing. `hyper` parses into
normalised types and refuses many malformed messages. `hudsucker` 0.25, a ready
MITM proxy, hands handlers `hyper` requests, so it inherits this.

## Decision

`aegis-http` implements HTTP/1.1 parsing and serialisation that keeps original
bytes. TLS is rustls over Tokio. HTTP/2 uses the `h2` crate (HTTP/2 has no
text form; Aegis shows a structured view). `hudsucker` is not a dependency.

## Trade-off

More code on the most hostile input we handle. Mitigated by strict limits,
fuzzing from the first commit, and strict framing for proxied traffic; lenient
or malformed sending is available only to operator-initiated requests.

## Rejected

`hudsucker` (fast start, wrong fidelity); `hyper` on both sides (same).
