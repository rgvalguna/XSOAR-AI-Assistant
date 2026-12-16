---
name: brief
description: Generate an Executive Incident Summary or a Leadership Briefing for an ARTEX-IR incident, in plain language for non-technical readers. Use when the analyst asks for "an executive summary", "a briefing", "something for management/leadership/the CISO", "a non-technical summary".
argument-hint: [incident-id] [executive|leadership] [md,txt,json,pdf,docx]
---

# /brief: executive and leadership briefings

Arguments: `$ARGUMENTS`

## Inputs

- Incident with a current assessment. If the latest assessment predates the newest evidence, run `/risk` first.
- Type: `executive` (summary of what happened, what is known and unknown, decisions taken) or `leadership` (situation, established facts, open questions, decisions awaiting approval). Default: `executive`.
- Formats as in `/report`.

## Steps

1. `status`; read the latest assessment and the decisions.
2. Write the narrative for a reader who does not know XDR, ATT&CK or the tooling:
   - what happened, in one or two sentences
   - what is affected (one workstation, one user account ...)
   - what has been done and what is being done
   - what is not yet known and when it is expected to be known, if the analyst has said
   - what decision, if any, is needed from the reader
3. Generate:
   ```
   .venv/Scripts/python -m artex_ir report <ID> --type executive --format md,docx --narrative-stdin <<'EOF'
   <narrative>
   EOF
   ```
4. Leadership usually needs real asset and user names: offer `--reidentify` (output goes to `restricted/<ID>/reports/`, which you do not read).

## Evidence rules

- Plain language must not change certainty. "We confirmed", "we suspect" and "we do not yet know" are the three registers; keep each statement in the right one.
- No reassurance the evidence does not support. Do not write "no data was accessed" when the record says data impact is unknown; write "we have not yet determined whether data was accessed".
- No blame, and no speculation about attacker identity or motive.
- Severity is given with its basis in one sentence, and as a range if it is one.
- Do not state business impact, regulatory or notification obligations unless the analyst supplied them; flag them as questions for the reader's organization.
- Leave technique IDs, hashes and command lines out of the narrative; they are in the technical report.

## Output

```
<Executive Incident Summary | Leadership Briefing> generated for <ID>
Files: <paths>
Decisions the briefing asks for: <list or none>
<obsidian:// link>
```

## Security

Briefings leave the SOC. Remind the analyst to check distribution against their organization's handling rules. Never include secrets, raw evidence or internal network detail in the narrative.

## Example

Executive narrative for INC-SYN-001: "On 30 November a staff member opened an e-mail attachment that started unauthorised software on their workstation. Our endpoint security tool recorded the activity and blocked one of its steps. We have confirmed the software ran; we have not yet determined whether it installed anything lasting or reached any data. The workstation is being disconnected from the network as a precaution, which takes it out of use until checks are complete. We currently rate the incident medium to high, depending on answers we expect from further checks. No decision is needed from you at this time."
