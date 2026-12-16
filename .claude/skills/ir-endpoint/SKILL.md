---
name: ir-endpoint
description: Assess a Cortex XDR endpoint record (xdr-get-endpoints output and related agent data) for an ARTEX-IR incident. Use when the analyst shares endpoint details or asks about agent status, isolation, protection state, or "is this host okay".
argument-hint: [incident-id]
---

# /ir-endpoint: XDR endpoint assessment

Arguments: `$ARGUMENTS`

## Inputs

`xdr-get-endpoints` output (table or JSON), on the clipboard or already ingested as kind `xdr-endpoint`.

## Steps

1. `status`, then ingest if new: `.venv/Scripts/python -m artex_ir ingest <ID> --clipboard --kind xdr-endpoint --command-id C-00n`.
2. Read the "XDR endpoints" table in the evidence note.
3. Report each field for what it is, using the table below.
4. Compare with earlier endpoint evidence: `.venv/Scripts/python -m artex_ir correlate <ID>` lists `endpoint-state-differs`. A difference with a later collection time is a state change; put it on the timeline (`timeline add ... --source E-00n --certainty confirmed`).
5. Record findings about agent state as `confirmed` facts about the agent, and keep host compromise questions as separate findings with their own status.

## Evidence rules

| Field | Shows | Does not show |
| --- | --- | --- |
| `endpoint_status` CONNECTED / DISCONNECTED / LOST | Whether the agent is talking to the tenant | Whether the host is compromised or clean. A disconnected agent is a visibility gap, not a verdict. |
| `operational_status` PROTECTED / PARTIALLY_PROTECTED / UNPROTECTED | Whether protection modules are running | That any specific attack was stopped |
| `assigned_prevention_policy` | Which policy is assigned | That the policy blocked this activity, or what its rules contain |
| `is_isolated` | Network containment state now | That the host is clean (isolated) or safe (not isolated). Isolation does not remove persistence. |
| `last_seen` | How current the record is | Anything after that time |
| `endpoint_version`, `content_version` | Agent and content age | Whether a detection existed for this threat |
| `users` | Users the agent reports | Who performed the activity |

**Never conclude that an endpoint is compromised, protected or safe from these fields alone.** State the agent facts, then say which behaviour evidence (alerts, process, file, network data) would answer the compromise question.

## Output

```
Endpoint HOST-00n (<E-00n>, collected <time>)
Agent: <status>, <operational status>, isolation <state>, last seen <time>
Shows: <agent facts>
Does not show: <the open compromise / containment questions>
Changed since <E-00m>: <differences or none>
Next step: <one command, or none>
```

## Security

Isolation, un-isolation and scans are state-changing: recommend through `/ir-containment` only. Refer to the host by its token.

## Example

E-002: HOST-001 CONNECTED, PROTECTED, AGENT_UNISOLATED, last seen 2026-11-30T10:10:00Z. You report: agent reachable and running, host still on the network at 10:10 UTC. You do not say the host is protected against the activity in E-001; alert 910001 was "Detected (Reported)", so PowerShell ran. Open question: is the activity still ongoing.
