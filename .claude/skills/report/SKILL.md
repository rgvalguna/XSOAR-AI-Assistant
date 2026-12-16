---
name: report
description: Generate an ARTEX-IR technical deliverable - Rapid Incident Assessment, Detailed Technical Incident Report, or Cortex XSOAR War Room Entry - in Markdown, TXT, JSON, PDF or DOCX. Use when the analyst asks for "a report", "write it up", "technical report", "rapid assessment", "war room note/entry".
argument-hint: [incident-id] [rapid|assessment|technical|warroom] [md,txt,json,pdf,docx]
---

# /report: technical reports

Arguments: `$ARGUMENTS`

## Inputs

- Incident with at least one assessment.
- Report type: `rapid` (one page, current state), `assessment` (the standard incident assessment with all its fields: classification, affected assets, detection outcomes, attack vector, scope, impact, actions, gaps, disposition), `technical` (full record), `warroom` (short Markdown entry to paste into the XSOAR War Room). Default: `technical`. Spot reports are `/spotreport`, briefings `/brief`, closure reports `/closure`.
- Formats: any of `md,txt,json,docx,pdf`. Default `md`. The Markdown version becomes a note in the vault; other formats go to `Reports/Exports/`.

## Steps

1. `status`. Run `validate <ID>`; fix errors before generating. The `report` command refuses to generate while validation has errors, and also checks your narrative: any indicator, command, technique or record id in it that is not in the record stops the report. Fix the text; use `--allow-unvalidated` only if the analyst tells you to, and say that it is logged.
2. Write the **narrative**: a short summary paragraph (3-8 sentences for technical, 2-4 for rapid and warroom). The template adds all tables (findings by status, timeline, ATT&CK, IOCs, evidence, commands, decisions) from the vault, so the narrative only needs to tell the story and state the conclusion.
3. For the technical report, have the `ir-evidence-validator` subagent check the narrative against the evidence notes before generating; fix whatever it flags.
4. Generate (narrative on stdin):
   ```
   .venv/Scripts/python -m artex_ir report <ID> --type technical --format md,pdf --narrative-stdin <<'EOF'
   <narrative>
   EOF
   ```
5. Real identifiers: reports in the vault use tokens. If the analyst needs real hostnames and users (always the case for a War Room entry they will paste into XSOAR), add `--reidentify`. That writes to `restricted/<ID>/reports/` only; tell the analyst the location. You cannot and must not read it.
6. Give the analyst the file paths and the `obsidian://` link.

## Evidence rules

- Every factual sentence in the narrative must match a finding and carry that finding's certainty: confirmed facts are stated plainly, suspected ones are worded as suspected, unknowns are named as unknown.
- Do not introduce anything in the narrative that is not in the vault record. If something is missing from the record, add the finding first.
- Do not smooth over contradictions or drop open gaps to make the report read better; the template lists them anyway.
- No technique IDs, commands or indicators in the narrative beyond those in the record.
- Keep narrative text free of backslashes and raw paths; refer to evidence ids instead.

## Output

```
<Report title> generated for <ID>
Files: <paths>
Re-identified copy: restricted/<ID>/reports/   (only if requested)
Open gaps carried in the report: <n>
<obsidian:// link>
```

## Security

- Reports inherit the sensitivity of the incident. The analyst decides who receives them.
- Never read or summarise a re-identified report.
- Indicators appear defanged.

## Example

`/report INC-SYN-001 technical md,pdf` → narrative: "On 30 November 2026 a macro-enabled document opened by USER-001 on HOST-001 launched PowerShell with an encoded command (confirmed, E-001). A request for a second-stage script from an external host followed and is suspected to have succeeded. A file write to the user profile was prevented. Whether any payload executed, and whether the local account creation seen two hours later persists, are not yet known. The host was connected and not isolated at 10:10 UTC (E-002); isolation was approved in D-001."
