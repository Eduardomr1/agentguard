# AgentGuard

Runtime security guardrails for LLM prompts, model outputs, tool invocations, agent memory, code patches, and multi-agent workflows.

## Language

### Auditing & Policy

**Audit Target**:
The classification of text under inspection — either an incoming prompt, a model output, or a tool-call payload — which determines which **Rule** set applies.
_Avoid_: Input type, scan mode, channel

**Rule**:
A deterministic security check identified by a prefixed code (such as `INJ`, `SEC`, `PII`, `TOOL`, `SH`, `PATCH`, `LED`) that matches hazardous content or policy breaches against an **Audit Target**.
_Avoid_: Detector, check, validator

**Finding**:
A single redacted security match produced by a **Rule**, carrying its severity, character span, and message without exposing the raw secret or PII value.
_Avoid_: Issue, alert, hit

**Policy**:
A declarative overlay of allowlists, severity overrides, category filters, and opt-in inline suppressions that shapes which **Findings** survive an audit.
_Avoid_: Ruleset config, filter profile

**Verdict**:
The final allow, warn, or block decision issued by a **Guard** together with its highest severity, **Violations**, and human-readable summary.
_Avoid_: Outcome, status, response

### Runtime Guards

**Guard**:
A specialized security gate governing one agentic attack surface — such as shell execution, unified diffs, file access, network egress, persistent memory, RAG retrieval, delegation, or execution budgets.
_Avoid_: Firewall, middleware, interceptor

**Violation**:
A policy breach recorded inside a **Verdict** by a **Guard**, tied to a domain rule code and severity threshold (`failOn`).
_Avoid_: Error, failure, fault

**Canary Token**:
A unique synthetic sentinel injected into system context so any appearance in a model output proves prompt leakage or covert exfiltration.
_Avoid_: Honeytoken, watermark, marker

**Trust Boundary**:
An explicit separation between privileged instructions and untrusted external data (user input, RAG chunks, tool outputs) enforced to prevent role spoofing and delimiter breakout.
_Avoid_: Context fence, prompt zone

**Approval Grant**:
A short-lived, single-use, cryptographically signed human authorization bound to one exact action name and canonicalized argument digest.
_Avoid_: Approval token, permission ticket

**Delegation Scope**:
The attenuated set of permitted actions, hop limit, and expiry carried across agent-to-agent handoffs to prevent confused-deputy privilege escalation.
_Avoid_: Handoff rights, agent role

**Audit Ledger**:
An append-only, hash-chained security log of redacted **Verdicts** and audit summaries whose unbroken linkage proves no historical entry was altered, removed, or reordered.
_Avoid_: Event log, history table, audit trail
