---
name: ir-ioc
description: List, review and curate indicators of compromise for an ARTEX-IR incident - IPs, domains, URLs, hashes, e-mail addresses - including hits in earlier incidents. Use when the analyst asks for "the IOCs", "indicators", "what should we block or hunt for", or "have we seen this before".
argument-hint: [incident-id]
---

# /ir-ioc: indicator extraction and review

Arguments: `$ARGUMENTS`

## Inputs

An incident with ingested evidence. Extraction already happened at ingest; this skill reviews the result.

## Steps

1. `.venv/Scripts/python -m artex_ir ioc list <ID>`: each IOC with type, defanged value, DBot label, evidence ids and other incidents.
2. Review against the evidence notes and sort every indicator into one of:
   - **relevant**: tied to the suspicious behaviour (C2 address, download URL, dropped file hash, sender address)
   - **context**: appears in evidence but is legitimate or incidental (vendor domains, OS binaries' hashes, documentation URLs)
   - **uncertain**: role not established
3. Add indicators the extractor missed (seen in an evidence note but not in the list):
   `.venv/Scripts/python -m artex_ir ioc add <ID> --type <ip|domain|url|sha256|sha1|md5|email> --value "<value>" --evidence E-00n`
4. For false extractions (a code identifier read as a domain, an ID read as a hash), tell the analyst which IOC note to delete in Obsidian; say why.
5. Report prior-incident hits prominently: the same indicator in another incident is a correlation lead, recorded as `suspected` linkage.

## Evidence rules

- An indicator is in the list because it appeared in evidence. That alone does not make it malicious.
- Host artifacts (file paths, registry keys) are listed in each evidence note under "Host artifacts"; they are hunting leads specific to this host, not global IOCs.
- Hashes of signed system binaries are context, never block-list candidates.
- Internal addresses and hosts are pseudonymized entities, not IOCs.
- Never add an indicator from memory or from outside the evidence.

## Output

```
IOCs for <ID>: <n> total

Relevant
| Type | Indicator (defanged) | Role | Evidence | DBot | Seen before |
Context (not for blocking)
- <indicator>: <why>
Uncertain
- <indicator>: <what would settle it>

Prior incidents: <ids, or none>
```

## Security

- Always write indicators defanged (`hxxp://`, `[.]`). Never produce a clickable malicious link.
- Block-list additions are state-changing: recommend via `/ir-containment`, never present a ready-to-run block command as routine.

## Example

INC-SYN-001: relevant = `203[.]0[.]113[.]77` (remote IP of the download, E-001; Suspicious, single vendor), `hxxp://cdn-update[.]badsite[.]example/a/stage2.ps1` (download URL), SHA256 `3b7e…c3d4` (file written to AppData; Bad, vendors conflict), `billing[@]invoices-portal[.]example` (sender, E-004). Context = SHA256 `9f2c…b3c4` (powershell.exe image, signed). No prior incidents.
