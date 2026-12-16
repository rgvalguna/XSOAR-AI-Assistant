"""Severity and confidence scoring. Criteria live in KB/Severity Matrix.md (editable)."""
from __future__ import annotations

import re

import yaml

from .vault import Config, ArtexError, read_note

DEFAULT_MATRIX = """\
# Each factor is scored 0-3 by the analyst (or Claude, citing evidence).
# Use "?" for a factor the evidence cannot answer yet: the result is then a range.
factors:
  malicious_activity:
    weight: 3
    levels:
      0: No evidence of malicious activity
      1: Suspicious activity, not confirmed malicious
      2: Malicious activity confirmed, and evidence shows it was blocked
      3: Malicious activity confirmed and it executed or succeeded
  asset_criticality:
    weight: 2
    levels:
      0: Test or isolated system
      1: Standard user workstation
      2: Server or privileged user's workstation
      3: Domain controller, critical business system or security infrastructure
  privilege:
    weight: 2
    levels:
      0: No account involved
      1: Standard user context
      2: Local administrator or service account
      3: Domain or enterprise administrator, or SYSTEM on a critical asset
  spread:
    weight: 2
    levels:
      0: No affected host confirmed
      1: Single host
      2: Several hosts
      3: Widespread or still spreading
  data_impact:
    weight: 3
    levels:
      0: No access to data indicated
      1: Access to data possible, no evidence of it
      2: Evidence of data access or staging
      3: Evidence of exfiltration, destruction or encryption
  persistence:
    weight: 1
    levels:
      0: No persistence mechanism found, and it was looked for
      1: Not yet examined
      2: Persistence suspected
      3: Persistence confirmed
  containment:
    weight: 2
    levels:
      0: Contained and verified
      1: Containment action taken, not verified
      2: Partially contained
      3: Not contained
# Percent of the maximum weighted score.
bands:
  critical: 75
  high: 50
  medium: 25
  low: 0
"""
YAML_BLOCK = re.compile(r"```ya?ml\s*\n(.*?)```", re.S)


def load_matrix(cfg: Config) -> dict:
    path = cfg.vault / "KB" / "Severity Matrix.md"
    text = DEFAULT_MATRIX
    if path.exists():
        _, body = read_note(path)
        m = YAML_BLOCK.search(body)
        if m:
            text = m.group(1)
    try:
        matrix = yaml.safe_load(text)
        assert isinstance(matrix["factors"], dict) and isinstance(matrix["bands"], dict)
    except Exception:
        raise ArtexError("Severity Matrix note does not contain a valid YAML block.") from None
    return matrix


def band(pct: float, bands: dict) -> str:
    for name, floor in sorted(bands.items(), key=lambda kv: -kv[1]):
        if pct >= floor:
            return name
    return "low"


def score(matrix: dict, factors: dict[str, str]) -> dict:
    """factors: {name: "0".."3" or "?"}. Factors not supplied count as unknown."""
    unknown_names = [k for k in factors if k not in matrix["factors"]]
    if unknown_names:
        raise ArtexError(f"Unknown factor(s): {', '.join(unknown_names)}. "
                            f"Valid: {', '.join(matrix['factors'])}")
    total_w = sum(f["weight"] * 3 for f in matrix["factors"].values())
    low = high = 0
    inputs, unknown = [], []
    for name, spec in matrix["factors"].items():
        raw = str(factors.get(name, "?")).strip()
        if raw == "?":
            unknown.append(name)
            high += spec["weight"] * 3
            inputs.append({"factor": name, "value": "?", "meaning": "unknown: not established by evidence"})
            continue
        if raw not in ("0", "1", "2", "3"):
            raise ArtexError(f"Factor {name} must be 0-3 or '?'.")
        v = int(raw)
        low += spec["weight"] * v
        high += spec["weight"] * v
        inputs.append({"factor": name, "value": v, "weight": spec["weight"],
                       "meaning": spec["levels"].get(v, spec["levels"].get(str(v), ""))})
    lo_pct, hi_pct = round(low / total_w * 100), round(high / total_w * 100)
    lo_band, hi_band = band(lo_pct, matrix["bands"]), band(hi_pct, matrix["bands"])
    return {"severity": lo_band if lo_band == hi_band else f"{lo_band}..{hi_band}",
            "severity_floor": lo_band, "severity_ceiling": hi_band,
            "score_pct": lo_pct if lo_pct == hi_pct else [lo_pct, hi_pct],
            "unknown_factors": unknown, "inputs": inputs,
            "note": ("Severity is a range because some factors are unknown; resolving them narrows it."
                     if unknown else "All factors supplied.")}


def confidence(findings: list[dict], evidence_kinds: set[str]) -> dict:
    c = sum(1 for f in findings if f.get("status") == "confirmed")
    s = sum(1 for f in findings if f.get("status") == "suspected")
    a = sum(1 for f in findings if f.get("status") == "assumption")
    g = sum(1 for f in findings if f.get("status") in ("missing", "unknown") and not f.get("accepted"))
    if c >= 2 and len(evidence_kinds) >= 2 and a == 0 and g == 0:
        level = "high"
    elif c >= 1:
        level = "medium"
    else:
        level = "low"
    return {"confidence": level,
            "basis": {"confirmed": c, "suspected": s, "assumptions": a, "open_gaps": g,
                      "evidence_kinds": sorted(evidence_kinds)},
            "rule": "high = at least 2 confirmed findings from at least 2 kinds of evidence, no assumptions "
                    "and no open gaps; medium = at least 1 confirmed finding; otherwise low."}
