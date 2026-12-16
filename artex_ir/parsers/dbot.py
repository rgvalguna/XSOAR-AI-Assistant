"""DBotScore interpretation. A DBot score is one vendor's reputation verdict, not proof."""
from __future__ import annotations

from ..sanitize import norm_key
from .warroom import walk_dicts

SCORE_LABELS = {0: "Unknown", 1: "Good", 2: "Suspicious", 3: "Bad"}
LABEL_SCORES = {v.lower(): k for k, v in SCORE_LABELS.items()}
LABEL_SCORES.update({"malicious": 3, "benign": 1, "none": 0})

CAVEATS = [
    "A DBot score is a reputation verdict from one source. It is not evidence that the indicator was active in this incident.",
    "Score 0 (Unknown) means no information, not clean. Score 1 (Good) reflects that vendor's knowledge at query time only.",
    "Weigh each score by its vendor and Reliability value; conflicting vendors must be reported as conflicting.",
]


def _score(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)) and int(value) in SCORE_LABELS:
        return int(value)
    text = str(value).strip().lower()
    if text.isdigit() and int(text) in SCORE_LABELS:
        return int(text)
    return LABEL_SCORES.get(text)


def _entry(d: dict):
    n = {norm_key(k): v for k, v in d.items()}
    if "indicator" not in n or "score" not in n or isinstance(n["indicator"], (dict, list)):
        return None
    score = _score(n["score"])
    if score is None:
        return None
    return {"indicator": str(n["indicator"]), "type": str(n.get("type", "")).lower(),
            "vendor": str(n.get("vendor", "") or ""), "score": score, "label": SCORE_LABELS[score],
            "reliability": str(n.get("reliability", "") or "")}


def parse(base: dict) -> dict:
    entries, seen = [], set()
    candidates = [d for doc in base["json"] for d in walk_dicts(doc)]
    candidates += [row for t in base["tables"] for row in t["rows"]]
    for d in candidates:
        e = _entry(d)
        if e:
            key = (e["indicator"].lower(), e["vendor"].lower(), e["score"])
            if key not in seen:
                seen.add(key)
                entries.append(e)
    by_ind: dict[str, dict] = {}
    for e in entries:
        agg = by_ind.setdefault(e["indicator"].lower(), {
            "indicator": e["indicator"], "type": e["type"], "max_score": 0, "min_score": 3, "vendors": []})
        agg["max_score"] = max(agg["max_score"], e["score"])
        agg["min_score"] = min(agg["min_score"], e["score"])
        agg["vendors"].append({"vendor": e["vendor"], "score": e["score"], "reliability": e["reliability"]})
    indicators = []
    for agg in by_ind.values():
        scored = [v["score"] for v in agg["vendors"] if v["score"] > 0]
        agg["label"] = SCORE_LABELS[agg["max_score"]]
        agg["conflict"] = bool(scored) and min(scored) == 1 and max(scored) >= 2
        agg["single_source"] = len(agg["vendors"]) == 1
        indicators.append(agg)
    return {"entries": entries, "indicators": indicators, "caveats": CAVEATS if entries else []}
