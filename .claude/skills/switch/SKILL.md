---
name: switch
description: Switch the active ARTEX-IR incident session, or list incidents to choose from. Use when the analyst says "switch to", "work on incident", "go back to", "which incidents are open", "list incidents".
argument-hint: [incident-id]
---

# /switch: change the active incident

Arguments: `$ARGUMENTS`

## Steps

1. No ID given: `.venv/Scripts/python -m artex_ir list` and show the incidents (ID, status, severity, title, last update), open ones first. Ask which one.
2. With an ID: `.venv/Scripts/python -m artex_ir switch <ID>`, then `status <ID>`.
3. Summarise where the investigation stands, from `status` only: severity, confidence, disposition, counts of confirmed / suspected / open findings, pending commands, and the latest assessment's first sentences.
4. Say what the sensible next action is (ingest pending output, `/analyze`, `/next`, `/closure`).

## Evidence rules

- **Each incident is a separate session.** After switching, everything you say comes from the new incident's `status`. Do not carry findings, indicators, hostnames or conclusions over from the incident you were just working on.
- Pseudonyms are per incident: `HOST-001` in one incident is not `HOST-001` in another. Never compare tokens across incidents.
- The only legitimate link between incidents is a shared external indicator, which `status` reports under `iocs.seen_in_other_incidents`. Report it as a lead (`suspected`), with both incident IDs.
- The CLI refuses a record that cites another incident's evidence. Do not work around it.

## Output

```
Active incident: <ID> — <title>
Status <..> | Severity <..> | Confidence <..> | Disposition <..>
Findings: <n> confirmed, <n> suspected, <n> open     Pending: <commands or none>
Where it stands: <two sentences from the latest assessment>
Suggested next: <one action>
<obsidian:// link>
```

## Security

Switching also changes which incident folder the specialist agents may read. Always switch before delegating work on a different incident.

## Example

`/switch INC-SYN-002` → "Active incident: INC-SYN-002 — PowerShell execution policy bypass on server. Open, severity unknown. 2 evidence notes, no findings yet. Suggested next: /triage."
