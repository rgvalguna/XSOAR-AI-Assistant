---
name: history
description: Retrieve the investigation history of an ARTEX-IR incident - evidence collected, agent tasks, findings, commands, assessment revisions, analyst decisions and reports, in order - and check the audit trail and evidence integrity. Use when the analyst asks "what have we done", "show the history", "investigation log", "audit trail", "who decided", "has anything been tampered with".
argument-hint: [incident-id]
---

# /history: investigation history

Arguments: `$ARGUMENTS`

## Steps

1. `.venv/Scripts/python -m artex_ir history <ID>`: every stored item in chronological order, plus the audit-chain result.
2. If the analyst asks about integrity or tampering, also run `.venv/Scripts/python -m artex_ir verify <ID>`: it re-hashes each raw evidence file against the hash recorded at ingest and re-checks the audit chain.
3. If they ask who did what: `.venv/Scripts/python -m artex_ir audit show <ID>` lists each write with its time, operation and engine (`claude`, or `ollama:<model>` for the local engine).
4. Present the history grouped by day, most recent last. Collapse routine entries; keep assessments, decisions and status changes prominent.

## Evidence rules

- This is the record of the investigation (what was collected and concluded, when). It is not the incident timeline (what the adversary did, when); that is `/timeline`. Do not mix the two.
- Report integrity results exactly: `ok`, `MISMATCH` (the raw file no longer matches its recorded hash), `raw-missing`, or `purged` (deleted on purpose under retention). A mismatch or a broken audit chain is told to the analyst immediately and plainly; do not explain it away.
- Assessment revisions are never overwritten. If severity changed, show each revision.
- Decisions are shown with their kind and the fact that the analyst made them. Never summarise a decision into something broader than its text.

## Output

```
History of <ID>: <n> entries from <first> to <last>
<date>
  <time>  evidence    E-001  xdr-incident (!xdr-get-incident-extra-data ...)
  <time>  task        T-001  ir-triage (done)
  <time>  assessment  A-001  severity medium, confidence medium (claude)
  <time>  decision    D-001  containment-approval
Assessment revisions: A-001 medium/medium → A-002 high/medium
Audit chain: ok (<n> entries)      Evidence integrity: ok | <problems>
```

## Security

Never read the raw evidence or the audit files directly; use the commands above. The audit log holds operation names and ids only.

## Example

`/history INC-SYN-001` → 4 evidence notes ingested 10:41-10:42, six findings, two commands (one awaiting approval), one assessment, two reports. Audit chain ok, 19 entries. Evidence integrity ok.
