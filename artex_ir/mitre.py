"""MITRE ATT&CK validation against a local index built from MITRE's official STIX bundle.

Technique IDs are only ever accepted if they exist in this index, so a mapping
cannot be invented. Refresh with `python -m artex_ir mitre update`.
"""
from __future__ import annotations

import datetime as dt
import json
import re
import urllib.request
from pathlib import Path

from .vault import Config, ArtexError, read_note, write_note, write_text

INDEX = Path(__file__).parent / "data" / "mitre_techniques.json"
SOURCES = [
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
]
ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")


def build_index(bundle: dict, source: str) -> dict:
    techniques, version = {}, ""
    for obj in bundle.get("objects", []):
        if obj.get("type") == "x-mitre-collection":
            version = obj.get("x_mitre_version", version)
        if obj.get("type") != "attack-pattern":
            continue
        ext = next((r for r in obj.get("external_references", [])
                    if r.get("source_name") == "mitre-attack"), None)
        if not ext or not ID_RE.match(ext.get("external_id", "")):
            continue
        techniques[ext["external_id"]] = {
            "name": obj.get("name", ""),
            "tactics": [p["phase_name"] for p in obj.get("kill_chain_phases", [])
                        if p.get("kill_chain_name") == "mitre-attack"],
            "deprecated": bool(obj.get("x_mitre_deprecated") or obj.get("revoked")),
            "url": ext.get("url", ""),
        }
    for tid, t in techniques.items():           # prefix sub-technique names with the parent's
        if "." in tid and tid.split(".")[0] in techniques:
            t["parent"] = techniques[tid.split(".")[0]]["name"]
    return {"attack_version": version, "source": source,
            "fetched": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d"),
            "techniques": dict(sorted(techniques.items()))}


def update(timeout: int = 120) -> dict:
    last = None
    for url in SOURCES:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "attack-index-builder"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                bundle = json.loads(resp.read().decode("utf-8"))
            index = build_index(bundle, url)
            if len(index["techniques"]) < 100:
                raise ArtexError("Downloaded bundle looks incomplete.")
            write_text(INDEX, json.dumps(index, indent=1))
            return {"techniques": len(index["techniques"]), "attack_version": index["attack_version"],
                    "source": url}
        except Exception as exc:  # try the next mirror
            last = exc
    raise ArtexError(f"Could not download the ATT&CK bundle: {type(last).__name__}")


def load() -> dict:
    if not INDEX.exists():
        raise ArtexError("ATT&CK index missing. Run: python -m artex_ir mitre update")
    return json.loads(INDEX.read_text(encoding="utf-8"))


def validate(ids: list[str]) -> list[dict]:
    index = load()["techniques"]
    out = []
    for raw in ids:
        tid = raw.strip().upper()
        t = index.get(tid)
        if not t:
            out.append({"id": raw, "valid": False, "reason": "not in the local ATT&CK index"})
        else:
            out.append({"id": tid, "valid": True, "name": t["name"], "parent": t.get("parent", ""),
                        "tactics": t["tactics"], "deprecated": t["deprecated"]})
    return out


def search(query: str, limit: int = 15) -> list[dict]:
    index = load()["techniques"]
    words = query.lower().split()
    hits = []
    for tid, t in index.items():
        hay = f"{tid} {t.get('parent', '')} {t['name']} {' '.join(t['tactics'])}".lower()
        if all(w in hay for w in words) and not t["deprecated"]:
            hits.append({"id": tid, "name": t["name"], "parent": t.get("parent", ""), "tactics": t["tactics"]})
    return hits[:limit]


def ensure_note(cfg: Config, tid: str) -> str:
    """Create KB/MITRE/<id>.md on first use. Raises for IDs not in the index."""
    res = validate([tid])[0]
    if not res["valid"]:
        raise ArtexError(f"{tid} is not a known ATT&CK technique ID; it cannot be cited.")
    path = cfg.vault / "KB" / "MITRE" / f"{res['id']}.md"
    if not path.exists():
        index = load()
        t = index["techniques"][res["id"]]
        full = f"{t['parent']}: {t['name']}" if t.get("parent") else t["name"]
        meta = {"type": "technique", "technique_id": res["id"], "name": full, "tactics": t["tactics"],
                "deprecated": t["deprecated"], "url": t["url"], "attack_version": index["attack_version"],
                "tags": ["ir/technique"]}
        body = (f"# {res['id']} {full}\n\nTactics: {', '.join(t['tactics']) or 'n/a'}\n\n"
                f"Reference: {t['url']}\n\nBacklinks list every finding mapped to this technique.\n\n"
                "## Analyst notes\n")
        write_note(path, meta, body)
    return res["id"]
