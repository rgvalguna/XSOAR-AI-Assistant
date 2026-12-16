"""Append-only, hash-chained audit log of every write to an incident record.

One JSON line per operation in audit/<incident>.jsonl. Each line carries the hash of the
previous line, so editing or removing an entry breaks the chain and `audit verify` reports
where. Entries hold operation names and record ids only, never evidence content.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .vault import Config, now

GENESIS = "0" * 64


def _path(cfg: Config, incident: str | None) -> Path:
    return cfg.root / "audit" / f"{incident or '_global'}.jsonl"


def _digest(prev: str, entry: dict) -> str:
    body = json.dumps(entry, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode("utf-8")).hexdigest()


def _last_hash(path: Path) -> str:
    if not path.exists():
        return GENESIS
    last = GENESIS
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                try:
                    last = json.loads(line).get("hash", last)
                except ValueError:
                    pass
    return last


def log(cfg: Config, incident: str | None, op: str, engine: str = "", **detail) -> None:
    path = _path(cfg, incident)
    path.parent.mkdir(parents=True, exist_ok=True)
    prev = _last_hash(path)
    entry = {"ts": now(), "op": op, "incident": incident or "", "engine": engine,
             "detail": {k: v for k, v in detail.items() if v not in (None, "", [], {})}}
    line = {**entry, "prev": prev, "hash": _digest(prev, entry)}
    with path.open("a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")


def verify(cfg: Config, incident: str | None = None) -> dict:
    folder = cfg.root / "audit"
    files = [_path(cfg, incident)] if incident else sorted(folder.glob("*.jsonl")) if folder.exists() else []
    results = []
    for path in files:
        if not path.exists():
            results.append({"file": path.name, "entries": 0, "ok": True, "note": "no audit entries yet"})
            continue
        prev, count, broken = GENESIS, 0, None
        for no, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not raw.strip():
                continue
            count += 1
            try:
                line = json.loads(raw)
                entry = {k: line[k] for k in ("ts", "op", "incident", "engine", "detail")}
                good = line.get("prev") == prev and line.get("hash") == _digest(prev, entry)
            except (ValueError, KeyError):
                good = False
            if not good:
                broken = no
                break
            prev = line["hash"]
        results.append({"file": path.name, "entries": count, "ok": broken is None,
                        **({"broken_at_line": broken} if broken else {})})
    return {"ok": all(r["ok"] for r in results), "files": results}


def read(cfg: Config, incident: str, limit: int = 200) -> list[dict]:
    path = _path(cfg, incident)
    if not path.exists():
        return []
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        try:
            line = json.loads(raw)
            out.append({k: line.get(k) for k in ("ts", "op", "engine", "detail")})
        except ValueError:
            continue
    return out[-limit:]
