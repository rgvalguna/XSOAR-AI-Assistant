---
name: gaps
description: Identify missing evidence, unanswered questions, unsupported findings and contradictions in an ARTEX-IR investigation. Use when the analyst asks "what are we missing", "what don't we know", "gaps", "is this enough", or before containment, reporting or closure.
argument-hint: [incident-id]
---

# /gaps: what is missing

Arguments: `$ARGUMENTS`

## Inputs

An incident with at least a first assessment.

## Steps

1. `status` and `.venv/Scripts/python -m artex_ir correlate <ID>`.
2. Collect gaps from four places:
   - findings with status `missing` or `unknown` (not `accepted`)
   - `correlate` output: findings without evidence, confirmed findings resting on a single evidence note, contradictions, evidence not cited by any finding, source-reported techniques not mapped, evidence with injection flags
   - timeline gaps (`status.timeline.gaps`)
   - the standard questions below that no finding addresses yet
3. Standard questions (add an `unknown` finding for each one not yet covered):
   - Initial access: how did it start, and is that evidenced?
   - Execution: did the payload run, or only attempt to?
   - Persistence: was it looked for (run keys, tasks, services, accounts)?
   - Credentials: any sign of credential access on the host?
   - Lateral movement: any other host contacting the same indicators?
   - Data: any access, staging or transfer?
   - Scope: other users who received the same lure or indicators?
   - Containment: is the activity stopped, and is that verified?
4. Rank gaps by how much the answer could change severity or the containment decision.
5. For the top gap, say which reference command could close it (`cmdref search <words> --read-only`). If none fits, say what data source is needed.
6. If the analyst states a gap cannot be closed and accepts it, record their decision:
   `.venv/Scripts/python -m artex_ir decision <ID> --kind accept-gap --finding F-00n --text "<their words>"`

## Evidence rules

- Absence of evidence is a gap, not a negative result. "No lateral movement" requires a query that looked and found none, with its scope.
- A contradiction between evidence items is a gap until explained.
- Do not downgrade a gap because it is inconvenient to close.
- Never record `accept-gap` on your own initiative.

## Output

```
Gaps for <ID>: <n> open
| # | Question | Why it matters | Could close it |
Contradictions: <..>
Single-source confirmed findings: <ids>
Evidence not used by any finding: <ids>
Most important gap: <one>. Suggested step: !<command> | <data needed>
```

## Security

Suggest read-only commands for closing gaps. Endpoint-touching commands (file retrieval, scripts) go through `/ir-containment` approval.

## Example

INC-SYN-001: open gaps = whether `updsvc.exe` executed (changes malicious_activity and persistence); whether the local account from alert 910004 exists now; what happened in the 106-minute timeline gap; whether other hosts contacted `203[.]0[.]113[.]77` (scope); data impact (no evidence either way). Top gap: activity in the gap window, closable with an XQL process event query scoped to the endpoint.
