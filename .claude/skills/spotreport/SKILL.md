---
name: spotreport
description: Generate a standardized Spot Report (5Ws and 1H - Case ID, Classification, WHAT, WHERE, WHEN, WHO, WHY, HOW, Technical Findings, Action Taken, Current Status, Assessment, Recommendations) for an ARTEX-IR incident. Use when the analyst asks for a "spot report", "SPOTREP", "5W1H", or a quick formatted report for supervisors.
argument-hint: [incident-id] [md,txt,json,pdf,docx]
---

# /spotreport: Spot Report (5W1H)

Arguments: `$ARGUMENTS`

## Inputs

An incident with at least a first assessment. Formats default to `md`.

## Steps

1. `.venv/Scripts/python -m artex_ir status <ID>`; if evidence is newer than the latest assessment, run `/analyze` first.
2. Decide each field from the record only:

   | Field | Source | If not established |
   | --- | --- | --- |
   | WHAT | what happened, from confirmed findings | Under Investigation |
   | WHERE | affected endpoints (tokens) and, if the analyst gave it, site or unit | Under Investigation |
   | WHEN | first and last observed events on the timeline, UTC | Under Investigation |
   | WHO | affected accounts; the actor only if evidenced | Under Investigation |
   | WHY | motive or objective: almost never evidenced early | Under Investigation |
   | HOW | attack vector with its status (confirmed / suspected) | Under Investigation |
   | Action Taken | commands run and analyst decisions recorded | None recorded |
   | Current Status | incident status, severity, disposition | from the record |
   | Recommendations | immediate actions for the reader to decide | Under Investigation |

   Any field you leave out is filled from the record or printed as "Under Investigation" ("Unknown" once the incident is closed). **Never guess a field to make the report look complete.**
3. Write the short Assessment paragraph (two to four sentences). You may delegate the draft to `ir-report-writer`.
4. Generate:
   ```
   .venv/Scripts/python -m artex_ir report <ID> --type spot --format md,pdf \
     --field "what=..." --field "how=... (suspected)" --field "recommendations=..." --narrative-stdin <<'EOF'
   <assessment paragraph>
   EOF
   ```
   The CLI validates the narrative and every field; anything that refers to an indicator, command, technique or record id not in the record stops the report. Fix the text, do not use `--allow-unvalidated` unless the analyst tells you to.
5. Supervisors usually need real names: offer `--reidentify` (written to `restricted/<ID>/reports/`, which you do not read).

## Evidence rules

- Keep each statement at the certainty of its finding. Mark suspected items as suspected inside the field text.
- WHY and WHO (actor) are attribution: `Under Investigation` unless a finding establishes them.
- Technical Findings are filled automatically from confirmed, suspected and open findings; do not restate them in the narrative.
- Plain language in the 5W1H fields: no hashes, command lines or technique IDs.

## Output

```
Spot Report generated for <ID>
Fields marked Under Investigation: <list>
Files: <paths>   Re-identified copy: restricted/<ID>/reports/ (if requested)
<obsidian:// link>
```

## Security

A spot report leaves the SOC. Remind the analyst to check distribution. No secrets, raw evidence or internal network detail in any field.

## Example

`/spotreport INC-SYN-001 md,docx` → WHAT "Unauthorised PowerShell activity started by a document opened from e-mail"; WHERE "HOST-001"; WHEN "2026-11-30T08:15:22Z to 2026-11-30T10:02:10Z (UTC, observed events)"; WHO "Affected account: USER-001. Actor: Under Investigation"; WHY "Under Investigation"; HOW "Malicious e-mail attachment (suspected)"; Action Taken "Isolation of HOST-001 approved (D-001)"; Recommendations "Verify isolation; check the host for persistence".
