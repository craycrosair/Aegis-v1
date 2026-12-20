# ADR-0034: Plugin SDK licence (D17)

Decision: D17 in the Aegis 1.0 master plan decision register

Status: **Superseded** by [ADR-0040](0040-open-source-licence.md) on 20 December 2026: the whole project, the SDK included, is Apache-2.0.

## Decision

Publish the WIT interfaces, the Rust and TypeScript SDKs and the plugin templates under MIT OR Apache-2.0, separate from the proprietary application, so third-party authors can build plugins and license them as they choose. First-party plugins stay proprietary. Until you decide, the SDK is not published

## Main trade-off

Permissive terms help adoption and need no agreement per author; a proprietary SDK keeps more control but every plugin author must accept your terms

## Notes

This record carries the decision as it stands in the master plan's register. Where an earlier
ADR (0010 to 0016) covers part of the same ground, this later decision governs. The detailed
specification lives with the work package that implements it.
