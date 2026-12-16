---
name: next
description: Recommend the single most useful next investigation command for an ARTEX-IR incident, validated against the approved command reference, then wait for its output. Use when the analyst asks "what next", "what should I run", "next step", "next command".
argument-hint: [incident-id]
---

# /next: one next step

Arguments: `$ARGUMENTS`

## Inputs

Current incident state. If a command is already pending (`recommended`, `needs-approval`, `approved`), remind the analyst of it first and ask whether to wait for it, skip it (`command mark <ID> C-00n --state skipped --note "<why>"`), or pick another.

## Steps

1. `status`; if you have not this session, also `correlate`.
2. Decide the question whose answer would most change severity, scope or the containment decision right now. One question.
3. Find a command for it: `.venv/Scripts/python -m artex_ir cmdref search <words> --read-only`, then `cmdref show <name>` for its arguments. Prefer read-only commands. Consult `KB/Playbooks/` if the analyst keeps procedures there.
4. If no reference command answers the question, do not invent one. Say what information is needed and from which kind of source; the analyst can add a command they know with `cmdref add`.
5. Build the command line using only arguments listed in the reference note and values from evidence. Use tokens for hosts and users; use the real `endpoint_id` values shown in evidence notes (they are not pseudonymized).
6. Record it:
   `.venv/Scripts/python -m artex_ir command recommend <ID> --name <name> --args "<arg=value ...>" --purpose "<the question it answers>" --expected "<what each plausible result would mean>"`
7. Present it with every warning the CLI returned, then **stop and wait**. Do not recommend a second command.

## Evidence rules

- The command must exist in `KB/Commands`; the CLI rejects anything else.
- `verified: false` → tell the analyst to confirm the command and arguments in their tenant and pack version first (`cmdref verify <name> --pack-version <x>` once confirmed).
- `arguments_not_in_reference` non-empty → remove those arguments or flag them as unconfirmed.
- State-changing commands come back as `needs-approval`: present them as a containment recommendation (`/ir-containment`), not as the next investigative step, unless the analyst asked for containment.
- XQL queries: never write XQL from memory as if tested. Prefer the purpose-built `xdr-xql-*` query commands; if a generic query is needed, describe what it must select and let the analyst write or confirm the XQL.
- Time frames: propose one that brackets the timeline, and say so.

## Output

```
Next step (<C-00n>)
!<command> <args>
Substitute: HOST-001 → the real hostname (you have the mapping)
Purpose: <question>
If it shows <A>: <meaning>.  If it shows <B>: <meaning>.  If empty: <meaning and limits>
Warnings: <UNVERIFIED / other, verbatim>
Then: copy the output and run /analyze
```

## Security

Never recommend sending internal identifiers to third-party reputation services. Never chain several commands or offer to run anything.

## Example

INC-SYN-001 after triage: question "is HOST-001 still connected and unisolated?" → `cmdref search endpoints --read-only` → `xdr-get-endpoints` (arguments include `hostname`). Recorded as C-001: `!xdr-get-endpoints hostname=HOST-001`, with the UNVERIFIED warning. You stop there.
