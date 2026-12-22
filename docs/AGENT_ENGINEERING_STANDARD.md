# Agent Engineering Standard

**Status:** Project engineering policy  
**Applies to:** Aegis desktop application, services, integrations, extensions, and development agents.

Aegis follows the shared project standard: use structured agents only where they provide measurable value, keep permissions narrow, and require evidence for completion. Aegis remains a security product first; AI must not weaken its security model or replace deterministic security controls.

## Required architecture

- **Brain:** A clearly scoped reasoning/planning layer for tasks that genuinely need it. Keep security-critical decisions deterministic wherever possible.
- **Playbooks:** Version-controlled procedures for reconnaissance workflows, testing methodology, triage, report generation, remediation guidance, and development tasks. Each playbook states scope, prerequisites, prohibited actions, expected outputs, and stop conditions.
- **Toolbox:** Explicitly allowlisted tools and integrations. Enforce least privilege, target scope, user authorization, and auditable execution. No unrestricted shell, network, filesystem, or credential access by default.
- **Context and memory:** Keep project configuration, engagement scope, user-approved context, and task state distinct. Do not silently persist secrets or cross-contaminate engagements.
- **Proof:** Findings must include reproducible evidence, affected assets, steps, timestamps where relevant, confidence, and validation status. Never report a scan or action as complete without execution evidence.

## Safety and approval gates

1. Require explicit authorization and scope before active testing.
2. Ask for approval before destructive, intrusive, externally visible, or out-of-scope actions.
3. Keep credentials and sensitive evidence protected; redact secrets in logs and reports.
4. Make tool execution observable, attributable, and interruptible.
5. Treat model output as a hypothesis until independently validated.
6. On failure, preserve diagnostics, stop unsafe retries, and provide a recovery path.

## Acceptance criteria

- Unit, integration, security, and regression tests pass for the changed scope.
- Tool permissions and scope enforcement are tested, including negative cases.
- Findings and generated reports can be traced to raw evidence.
- UI and existing working workflows remain intact unless a change is explicitly approved.
- Release claims are backed by reproducible build and packaging checks.

## Project-specific rule

Aegis may use specialized AI agents for planning, triage, explanation, and report assistance. Agents must not autonomously expand scope, suppress uncertainty, or execute high-impact actions without approval. The user remains in control of major gates.
