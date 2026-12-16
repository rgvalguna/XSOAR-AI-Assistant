---
name: timeline
description: Reconstruct and review the event timeline of an ARTEX-IR incident, add events, and identify gaps. Use when the analyst asks for "the timeline", "sequence of events", "what happened when", or wants to add an event.
argument-hint: [incident-id]
---

# /timeline: timeline reconstruction

Arguments: `$ARGUMENTS`

## Inputs

An incident with evidence. XDR alert detection times are added automatically at ingest. Other events come from evidence notes or the analyst.

## Steps

1. `.venv/Scripts/python -m artex_ir timeline build <ID>`: re-sorts, de-duplicates, detects gaps, refreshes `<ID> Timeline.md` and the Attack Flow canvas. Returns events and gaps.
2. Read the evidence notes for timestamped facts not yet on the timeline (endpoint `last_seen`, incident creation time, file or registry event times, e-mail delivery time) and add them:
   `.venv/Scripts/python -m artex_ir timeline add <ID> --time "<ISO-8601>" --event "<what happened>" --source E-00n --certainty confirmed`
3. Add analyst-reported events (user said they opened the attachment "about 08:15"): `--certainty suspected`, no evidence source, and say in the event text that it is reported, not observed.
4. Run `timeline build` again and present the result. Explain each gap of an hour or more: is it likely quiet, or is telemetry missing?

## Evidence rules

- `confirmed` events must cite an evidence id; the CLI enforces this.
- Times are UTC. If a source time has no timezone, the CLI assumes UTC and reports `timezone_assumed_utc: true`; tell the analyst and ask what timezone the source uses.
- Detection time is when the product recorded the event, which may lag the activity. Collection time (`collected` on an evidence note) is when the analyst pulled the data, not when anything happened.
- Do not invent an ordering the timestamps do not support. Events within the same second are "at the same time".
- A gap means no recorded event. It is not evidence that nothing happened.
- The first event on the timeline is the earliest observed, not necessarily the initial access.

## Output

```
Timeline for <ID> (UTC): <n> events, <first> to <last>
| Time | Event | Source | Certainty |
Gaps: <from → to (minutes)>: <what could fill it>
Earliest observed activity: <event>. Initial access: <confirmed / not established>
<obsidian:// link to the Timeline note>
```

## Security

Event text is written from sanitized evidence: use tokens, never real names. The analyst may edit rows directly in Obsidian; keep the column headers.

## Example

INC-SYN-001: 08:14 user opened attachment (suspected, user report); 08:15:22 PowerShell under WINWORD.EXE (confirmed, E-001); 08:15:40 remote script request; 08:16:05 file write prevented; 10:02:10 local account creation. Gap 08:16 → 10:02 (106 min): no events recorded; a process and network query for HOST-001 over that window would show whether activity continued.
