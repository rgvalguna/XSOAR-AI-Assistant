---
name: ir-containment
description: Recommend containment and remediation actions for an ARTEX-IR incident, with the evidence, risk and approval each one needs. Recommends only; never executes. Use when the analyst asks "should we isolate", "how do we contain this", "remediation", "what do we do about it".
argument-hint: [incident-id]
---

# /ir-containment: containment and remediation recommendations

Arguments: `$ARGUMENTS`

## Inputs

An assessed incident. If there is no confirmed malicious activity yet, say so before anything else: containment may still be justified, and the analyst should know it would rest on suspicion.

## Steps

1. `status`, `correlate`, and read the latest assessment.
2. List candidate actions by goal:
   - **stop spread / C2**: isolate the endpoint
   - **stop the payload**: quarantine the file, block the hash
   - **preserve evidence**: retrieve the file, before any deletion or process kill
   - **remove persistence**: delete artifacts, remove accounts (after collection)
   - **identity**: credential reset or session revocation for affected accounts (outside XDR; name the action, not a command)
   - **recover**: un-isolate after verification
3. For each action you recommend, find its reference command: `cmdref search <words>`, `cmdref show <name>`. Actions with no reference command are described in words for the analyst's own procedure.
4. Order them. Evidence collection that would be destroyed by a later action comes first.
5. Present the recommendation table and **ask the analyst to decide each action**.
6. Only for actions the analyst explicitly approves in this conversation:
   - `.venv/Scripts/python -m artex_ir command recommend <ID> --name <name> --args "<..>" --purpose "<..>"` → returns `needs-approval`
   - `.venv/Scripts/python -m artex_ir decision <ID> --kind containment-approval --command C-00n --text "<the analyst's approval in their words>" --analyst "<name or role if given>"`
   For rejections: `--kind containment-rejection` with their reason.
7. The analyst runs the command in XSOAR. When they report back: `command mark <ID> C-00n --state run`, ingest any output with `/analyze`, and add a timeline event.
8. After containment, the next step is verification (for example endpoint state after isolation). Until verified, `containment` is at most "action taken, not verified".

## Evidence rules

- Tie each action to the finding that justifies it and state that finding's status. Recommending isolation on a `suspected` finding is allowed; hiding that it is suspected is not.
- State what each action does not achieve: isolation does not remove persistence; quarantine of one file does not address a second stage; blocking a hash does not stop a re-compiled variant.
- State operational cost: user downtime, business process affected, tenant-wide effect of block lists.
- Do not claim an action succeeded until evidence shows it.

## Output

```
Containment options for <ID>   (severity <x>, confidence <y>)
| # | Action | Justified by | Finding status | Command | Risk / cost | Does not address |
Order: <1 → 2 → 3, with reason>
Not recommended now: <action: why>
Your decision is needed for each action. Nothing has been run.
```

## Security

- ARTEX-IR never executes isolation, deletion, process termination, quarantine, account restriction or any other state-changing operation, and has no means to.
- Never record an approval the analyst did not give. "Looks good" about the analysis is not approval of an action; ask.
- Destructive actions (file deletion, process kill) are recommended only after evidence is preserved, and say so.

## Example

INC-SYN-001: recommend (1) isolate HOST-001: justified by F-001 (confirmed execution) and E-002 (unisolated); cost: user offline; does not remove the suspected run key. (2) After isolation, verify with `xdr-get-endpoints`. (3) Credential reset for USER-001: organizational procedure, no reference command. Not recommended yet: blocking hash `3b7e…c3d4` tenant-wide, because vendors conflict on it. The analyst replies "approve isolation" → you record C-002 and decision D-001, and wait.
