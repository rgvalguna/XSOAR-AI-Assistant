---
name: interpret
description: Interpret Cortex XSOAR DBot scores and reputation command output (!ip, !domain, !url, !file) for an ARTEX-IR incident. Use when the analyst shares DBotScore context, indicator enrichment results, or asks "what does this score mean", "is this hash bad".
argument-hint: [incident-id]
---

# /interpret: reputation output interpretation

Arguments: `$ARGUMENTS`

## Inputs

DBotScore output (JSON context or War Room table) on the clipboard or already ingested as an evidence note of kind `dbot`.

## Steps

1. `status`, then ingest if new: `.venv/Scripts/python -m artex_ir ingest <ID> --clipboard --kind dbot --command-id C-00n`.
2. Read the evidence note's "DBot scores" table: indicator, type, highest score, each vendor's score and reliability, conflict and single-source flags.
3. For each indicator, state:
   - the score per vendor with its reliability rating
   - whether vendors conflict
   - where the indicator appears in this incident's evidence (`.venv/Scripts/python -m artex_ir ioc list <ID>` shows evidence and other incidents)
4. Record or update findings. A reputation result supports findings such as "hash X is rated Bad by VendorA (reliability B) [E-00n]". It does not support "the file is malware" as confirmed unless behaviour evidence agrees.

## Evidence rules

| Score | Label | What you may say |
| --- | --- | --- |
| 0 | Unknown | No information from that vendor. Never "clean". |
| 1 | Good | That vendor considered it benign at query time. Not proof of safety. |
| 2 | Suspicious | A lead. Status `suspected` at most. |
| 3 | Bad | That vendor classifies it malicious. Strong lead; `confirmed` only for "rated Bad by <vendor>". |

- Always name the vendor and reliability. A single low-reliability source is weak.
- Conflicting vendors are reported as conflicting, with both values.
- A score says nothing about whether the indicator was active on the host. Tie it to behaviour evidence separately.
- Shared infrastructure (CDNs, cloud IPs, URL shorteners) often scores badly or well for unrelated reasons; say so when relevant as an `assumption`.
- Never add verdicts from your own memory of an indicator. Only the evidence counts.

## Output

```
DBot results in <E-00n>
- <indicator, defanged> (<type>): <VendorA>=3 Bad [B], <VendorB>=1 Good [C]  → vendors conflict
  Seen in: <E ids>   Other incidents: <ids or none>
  Supports: <finding id / new finding>   Does not show: <what remains unknown>
Next step: <one command, or none>
```

## Security

- Reputation lookups send the indicator to third parties. Never recommend looking up internal addresses, tokens (`IP-INT-001`) or URLs that carry internal names or credentials.
- Write indicators defanged in chat.

## Example

E-003: SHA256 `3b7e...c3d4` scored 3 by VendorA (B) and 1 by VendorB (C); IP `203[.]0[.]113[.]77` scored 2 by VendorA only; domain scored 0. You report the hash as "rated Bad by one of two vendors, vendors conflict", the IP as single-source suspicious, the domain as no information, and keep "whether the dropped file is malicious" at `suspected`.
