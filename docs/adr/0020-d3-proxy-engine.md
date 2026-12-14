# ADR-0020: Proxy engine (D3)

Decision: D3 in the Aegis 1.0 master plan decision register

Status: **Accepted**: approved by the owner on 14 December 2026

## Decision

Build the listener and MITM side in the planned `aegis-http` crate: an own byte-exact HTTP/1.1 parser and writer, the hyperium `h2` crate for normal HTTP/2 proxying plus an own frame writer for raw HTTP/2 sends, rustls and rcgen for TLS. The existing `aegis-net` stays the only outbound dialer. Rama is not adopted; spike S2 validates this design, and Rama behind the same trait is the fallback only if S2 misses its targets

## Main trade-off

More code to own, but a pentest proxy must replay malformed requests exactly, and one dialer keeps the egress guarantee simple

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
