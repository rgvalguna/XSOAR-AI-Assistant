"""Deterministic parsers for Cortex XSOAR 6 War Room output, DBot scores and Cortex XDR data."""
from . import dbot, warroom, xdr  # noqa: F401


def parse(text: str, kind: str = "auto") -> dict:
    """Parse sanitized evidence text. Returns {kind, base, dbot, xdr}."""
    base = warroom.parse(text)
    d = dbot.parse(base)
    x = xdr.parse(base)
    if kind == "auto":
        if x["alerts"] or x["incident"]:
            kind = "xdr-incident" if x["incident"] else "xdr-alerts"
        elif x["endpoints"]:
            kind = "xdr-endpoint"
        elif d["entries"]:
            kind = "dbot"
        elif any(t.get("csv") for t in base["tables"]):
            kind = "csv"
        elif base["commands"] or base["tables"] or base["json"]:
            kind = "warroom"
        else:
            kind = "text"
    return {"kind": kind, "base": base, "dbot": d, "xdr": x}
