---
name: risk
description: Assess severity, confidence and impact of an ARTEX-IR incident using the editable Severity Matrix, and record a new assessment revision. Use when the analyst asks "how bad is this", "what's the severity", "risk assessment", "should we escalate", or after evidence changes the picture.
argument-hint: [incident-id]
---

# /risk: severity, confidence, impact

Arguments: `$ARGUMENTS`

## Inputs

Current findings. The scoring criteria are in `KB/Severity Matrix.md` (the analyst may have changed them).

## Steps

1. `status`, and `.venv/Scripts/python -m artex_ir risk --matrix` to read the current factors and level wording.
2. Choose a value 0-3 for each factor **only where a finding supports it**, and name that finding. Otherwise use `?`.
3. Score:
   `.venv/Scripts/python -m artex_ir risk <ID> --factor malicious_activity=3 --factor asset_criticality=? --factor privilege=1 --factor spread=1 --factor data_impact=? --factor persistence=2 --factor containment=3`
   Output: `severity` (a range `low..high` when factors are unknown), `unknown_factors`, and `confidence` with its basis.
4. Explain the result: which factors drive it, and which unknown factor would move it most.
5. Record it: `.venv/Scripts/python -m artex_ir assess <ID> --severity <floor of the range, or a higher value the analyst sets> --confidence <computed value> --summary "<..>" --impact "<..>" --basis "<factor=value (finding id) ...; unknown: ...>"`.
6. If the analyst sets a different severity than computed, record theirs and add a decision: `decision <ID> --kind note --text "Severity set to <x> by analyst: <their reason>"`.

## Evidence rules

- Asset criticality and data sensitivity usually are not in XDR evidence. Ask the analyst; until then they are `?`. Do not guess from a pseudonymized hostname.
- `containment=0` (contained and verified) needs evidence of both the action and its verification. Isolation status alone supports at most `1`.
- `persistence=0` needs evidence that persistence was looked for. Not examined is `1`.
- Confidence is computed from the findings: it is confidence in the assessment, not the probability the incident is real.
- Report the range. Do not collapse `medium..critical` to one word without saying what is unknown.
- Impact has two parts: security impact (what the adversary gained) and operational impact (what the response costs: isolated host, user downtime). Mark each part known or unknown.

## Output

```
Risk: <ID>
Severity: <floor>..<ceiling>  (score <lo>-<hi>% of maximum)     Confidence: <level>
| Factor | Value | Basis |
Unknown factors: <list>. Most influential to resolve: <factor>, because <reason>
Security impact: <..>      Operational impact: <..>
Recorded as assessment <A-00n> (was severity <x>, confidence <y>)
```

## Security

Severity is advice. Escalation and notification decisions belong to the analyst and their organization's procedure.

## Example

INC-SYN-001 after E-001..E-003: malicious_activity=3 (F-001 confirmed execution), privilege=1 (standard user context in the alerts), spread=1 (one host in evidence), persistence=2 (suspected, alert 910004), containment=3 (E-002: not isolated), asset_criticality=?, data_impact=?. Result `medium..high`, confidence medium. Most influential unknown: data_impact (weight 3).
