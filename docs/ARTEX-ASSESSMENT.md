# ARTEX framework assessment

Assessment of `https://github.com/BaaRai/ARTEX` as a possible base for ARTEX-IR, covering reuse, security and licensing.

**Conclusion: ARTEX-IR reuses design ideas from ARTEX and none of its code.** ARTEX was not cloned, installed, built or executed at any point.

## How it was assessed

Date: 2026-12-10. Method: read-only, over HTTPS, from GitHub. Nothing from the repository was run.

Read: repository metadata and the full file tree (1,860 entries), `README.md`, `INSTALL.md`, `SECURITY.md`, `RSI.md`, `.env.example`, `config.example.json`, `docs/ARCHITECTURE.md`, `docs/MCP-CONTAINERS.md`, `LICENSE`.

Not read: the Go source code, the bodies of the `skills/*/SKILL.md` files, `docs/SANDBOX.md`, `docs/OPS.md`. Statements below about behaviour are what the project's own documentation says, not something verified in code.

No text addressed to AI agents or reviewers was found in the pages read.

## What ARTEX is

| Item | Finding |
| --- | --- |
| Version | v0.7.1 (tags back to v0.4.0) |
| Purpose | "Self-hosted multi-agent offensive security. A planner explores, workers run real tools" |
| Stack | Go backend, PostgreSQL 16+, Docker container per task, Next.js UI embedded in the binary |
| Offensive tooling | nmap, nuclei, httpx, katana, ffuf, dalfox, sqlmap; a recording MITM proxy with a generated CA; a browser extension that captures authenticated sessions; a shared browser with operator take-over; a Ghidra sidecar; skills including `edr-bypass-re`, `api-recon`, `nuclei-scan` |
| LLM providers | Anthropic, OpenAI, OpenAI-compatible relays, Bedrock gateway, Ollama. Requires `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`, or Ollama |
| Claude Code subscription | No supported path. No Claude Code, Agent SDK or subscription-login integration is documented |
| "ARTEX-CC" | Not mentioned anywhere in the repository |
| Host OS | Linux with Docker. Bash installer; the isolation model needs POSIX ownership; Windows needs WSL2 on a native ext4 filesystem |
| Agent runtime | A separate SDK, `norma`, from the original author |

## Why its code is not reused

1. **It cannot run on the Claude subscription.** The requirement is Claude Code on an existing subscription with no API spend. ARTEX's agent loop calls model APIs with keys.
2. **The runtime is out of proportion and does not fit the workstation.** A Go server with about 270 routes, PostgreSQL, a Docker sandbox with an egress proxy, and a web UI, to support a single analyst who pastes command output. This machine has neither Docker nor WSL.
3. **Its purpose is the opposite of the requirement.** Most of the codebase exists to drive scanners, interception and exploitation. Making it defensive means deleting the majority and then trusting that what remains has no offensive path left. Building the small defensive part independently is less work and leaves nothing to trust.

## Security assessment

Relevant to a SOC deployment decision, from the project's own `README.md` and `SECURITY.md`:

- The process isolation is described by the maintainers as "a containment layer, not a sandbox".
- Chromium runs with `--no-sandbox` on Linux.
- The executor can read every task's transcripts.
- DNS enrichment bypasses the egress proxy.
- `ARTEX_ALLOW_UNISOLATED=1` and `ARTEX_SANDBOX=off` start the server without isolation.
- When a task has no allow-list there is no allow rule to apply (documented as an accepted gap).
- Scanner output files are trusted input.
- `ARTEX_RSI_LESSONS=inject` appends learned "lessons" to system prompts, which is a memory-poisoning surface.
- Maintenance is best-effort.

Supply chain:

- The repository was created on 2026-10-08 and its history was rewritten on 2026-10-23.
- It is a "community continuation" of `Autumn-27/ARTEX`, whose original repository is no longer public. The reason is not stated.
- Star and fork counts are very high for a two-month-old repository. Treat popularity as no evidence of review.
- Releases have SHA-256 sums, a CycloneDX SBOM and GitHub build attestations. No GPG or cosign signatures were found.
- `install.sh` can install Docker and writes `.env`.

**Recommendation:** do not deploy ARTEX in the operational SOC environment. If the team wants to evaluate it as a red-team tool, that is a separate decision for an isolated lab, with authorization.

## Licensing assessment

- `LICENSE` is the standard AGPL-3.0 text.
- The README adds maintainer terms ("Prohibited actions", a disclaimer, and deemed acceptance on download). AGPL section 10 forbids further restrictions; whether those terms are enforceable or conflict with the licence is a question for counsel.
- No contributor licence agreement or trademark notice was found.
- AGPL obligations attach to derivative works and to offering a modified version over a network. Copying ARTEX code into ARTEX-IR would bring those obligations, on top of the unclear provenance.

ARTEX-IR contains no ARTEX code, so none of this applies to it. Ideas and architecture patterns are not covered by copyright. The name "ARTEX-IR" was chosen by the project owner; if the tool is ever shared outside the organization, consider a name that does not suggest it is derived from ARTEX.

## Reusable component inventory

| ARTEX component | Decision | In ARTEX-IR |
| --- | --- | --- |
| Agent orchestration: planner, workers, human in the loop | Idea reused | The Claude Code session (or the local orchestrator) delegates to ten specialist agents; [route.py](../artex_ir/route.py) decides which |
| Planning and task delegation | Idea reused, simplified | Deterministic routing by evidence kind and progress; Task notes record each delegation |
| Shared agent memory (workers search each other's traces) | Already present | The vault record, read by every agent |
| Investigation state | Already present | Per-incident folders; [records.py](../artex_ir/records.py) |
| Evidence and findings: "verified only with bound proof and verbatim quotes" | Idea reused | Findings carry quotes that must appear verbatim in the cited evidence note; [validate.py](../artex_ir/validate.py) |
| Asset graph and exploration graph | Already present | Entity and IOC notes; Command and Task notes |
| Knowledge retrieval | Already present | Command reference, ATT&CK index, Threat Intel and Playbook notes |
| Untrusted tool output framed as data | Already present | Fenced evidence, injection scan, delimited evidence blocks for the local model |
| Approval gate recording who decided (human, rule, model, system) | Idea reused | Decisions record `decided_by: human`; any other value is refused |
| Run budgets with a wrap-up reserve | Idea reused, simplified | Conditional agent activation; per-agent model choice; capped answers and timeouts in the local engine |
| Audit trail of gate changes | Idea reused | Hash-chained audit log; [audit.py](../artex_ir/audit.py) |
| Reporting (Markdown, CSV, JSON) | Not needed | ARTEX-IR already renders eight report types in five formats |
| MCP client with containerized servers | Excluded | No MCP: the CLI gives validated writes and the agents are deliberately tool-less |
| Dashboard and chat UI (Next.js) | Excluded | Claude Code and Obsidian; a terminal chat for the local engine |
| Notifications (e-mail, Slack, Telegram, ...) | Excluded | Outbound channels are a data-leak path for incident data |
| Scanners, MITM proxy and CA, browser take-over, session capture, `edr-bypass-re`, recon skills | **Excluded** | Nothing equivalent exists |
| Ghidra sidecar | Excluded | Malware analysis is limited to supplied metadata and telemetry |
| Docker sandbox and egress proxy | Excluded | Nothing executes, so there is nothing to sandbox |
| PostgreSQL dual-graph engine | Excluded | Markdown notes |
| Self-improvement loops (RSI) | Excluded | No self-modification and no learned prompt injection |

## How the defensive boundary is enforced in ARTEX-IR

By construction and configuration, not by instructions to the model:

- There is no code that scans, connects to a target, exploits, intercepts traffic, handles credentials or executes artifacts. The only network client is the Ollama client, which refuses any host other than this machine.
- Specialist agents are defined with `tools: Read, Grep, Glob`. A hook additionally denies them every other tool and every path outside the active incident's folder, the IOC notes and the knowledge base.
- `WebFetch` and `WebSearch` are denied for the whole project.
- The local model has no tools at all: Python passes it text and parses JSON back.
- Every write goes through the CLI, which validates it; state-changing commands cannot be marked as run without a recorded human decision; no engine can record a decision.
- `production_api_enabled` and `external_enrichment_enabled` are `false`, and there is no client code behind either.
