# ADR-0036: Kiro's model endpoints (D10, D18)

> Note, 21 December 2026: the assistant and mascot this record calls Kiro is now named **Aelo**. The owner renamed it because AWS ships an AI agent called Kiro. The record keeps its original wording.

Status: **Accepted**: decided in the build of 14 December 2026 under the owner's instruction
to make the product and design calls ("don't ask me anything I just want the production
working app").

## Context

Kiro, the assistant in the right-hand panel (D18), talks to language models the operator
adds: local servers (Ollama, LM Studio, vLLM and other OpenAI-compatible servers) and
cloud APIs (OpenAI-compatible services, Anthropic). These endpoints are not targets: the
scope does not and should not name them. ADR-0003 makes `aegis-net` the only place that
connects, and every target connection goes through `Egress::send` with a project policy.

## Decision

1. **A second, narrow path in `aegis-net`.** `Egress::service_call` reaches an
   operator-configured service endpoint. It still dials only through `dial.rs`
   (`connect_service`, which checks the connected peer against the checked addresses),
   uses the same resolver, the same TLS configuration with the platform verifier, no
   redirects, bounded time and response size, and refuses caller-set framing headers.
2. **Endpoint rules.** Plain http only when every resolved address is loopback or private;
   https to any routable address; never unspecified, multicast, reserved or link-local
   addresses (so never a cloud metadata service), and never one of Aegis's own listeners.
3. **Local by default (D10).** A model counts as local only when its URL names this
   machine or a private address literally; a name that resolves there still counts as
   cloud, because what a name resolves to can change. Anthropic is always cloud. A cloud
   model answers in a project only after the operator allows cloud models for that
   project; the allowance is kept per project in `ai.json` and audited.
4. **What a model sees.** *Superseded by ADR-0042 (21 December 2026):* every model,
   local or cloud, and every outside agent reads through one redaction boundary that
   replaces secrets in headers, URLs and bodies with origin-bound references. (This
   item first masked ten header names for cloud models only.)
5. **Keys.** API keys live only in the desktop keyring (Secret Service, purpose
   `ai-provider-key`). `ai.json` holds the model list without secrets. With no keyring
   running, saving a key fails and says so; nothing falls back to a file.
6. **Actions (D10, D11).** Kiro reads the project through tools (project, scope check,
   history search, one exchange, Repeater tabs) and may open a request in Repeater, which
   sends nothing. Sending a request or adding a scope rule is an action card. Approval
   names the SHA-256 digest of the card's kind, title and content; a different digest is
   refused. An approved send goes through Repeater and therefore through the scope gate
   and the project's policy, and is recorded in history.
7. **Memory.** The chat of each project is kept in memory for the life of the app.

## Consequences

- The model client (`aegis-ai`) is pure: it builds and parses requests and has no I/O, so
  it cannot open a connection of its own.
- Text a model returns is shown as text only. It never runs and never sends anything by
  itself.
- A chat does not survive a restart. Saving chats with the project is later work.
