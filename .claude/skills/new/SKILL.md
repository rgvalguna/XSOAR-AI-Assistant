---
name: new
description: Create a new ARTEX-IR incident workspace in the Obsidian vault. Use when the analyst starts a new investigation, gives a new XSOAR incident ID, or says "new incident", "open a case", "start investigating".
argument-hint: <incident-id> [short title]
---

# /new: open an incident workspace

Arguments: `$ARGUMENTS`

## Inputs

- **Incident ID** (required): letters, digits, `-`, `_`. Use the XSOAR incident number with a prefix if the analyst has a convention, e.g. `INC-48213`. If none was given, ask for it.
- **Title** (required): a short neutral description. Do not put hostnames, user names or other identifiers in it; describe the behaviour ("Suspicious PowerShell from Office document").
- **Original details** (optional, recommended): the XSOAR incident summary. The analyst copies it to the clipboard; you never see the raw text.

## Steps

1. Check it does not already exist: `.venv/Scripts/python -m artex_ir list`.
2. Ask the analyst to copy the incident details from XSOAR (or to drop a file into `restricted/inbox/`), then run one of:
   - `.venv/Scripts/python -m artex_ir new <ID> --title "<title>" --source "<e.g. Cortex XDR>" --clipboard`
   - `.venv/Scripts/python -m artex_ir new <ID> --title "<title>" --inbox <filename>`
   - without details: omit the source flag.
3. Read the hub note path returned in `hub` and check the sanitized details for anything that still looks like a real name, host or address. If you see one, tell the analyst (see CLAUDE.md, evidence handling rule 4).
4. Report the result and suggest `/triage` once the first evidence is available.

## Evidence rules

Creating the workspace establishes nothing. Do not state severity, scope or cause at this point; the incident starts at severity `unknown`, confidence `low`.

## Output

```
Incident <ID> created: <sanitized title>
Details: <n> identifiers pseudonymized, <n> secrets removed   (from "sanitized")
Next: copy the first XSOAR output and run /triage
<obsidian:// link to the hub note>
```

## Security

- Never ask the analyst to paste raw details into chat. If they already did, say it has been transmitted and still ingest via clipboard so the record is complete.
- Never read `restricted/` or the clipboard yourself.

## Example

Analyst: `/new INC-SYN-001 Suspicious PowerShell from Office document`
You: ask them to copy the XSOAR incident summary, then run
`.venv/Scripts/python -m artex_ir new INC-SYN-001 --title "Suspicious PowerShell from Office document" --source "Cortex XDR" --clipboard`
and reply with the four-line output above.
