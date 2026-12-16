"""Approved command reference: one note per command in KB/Commands."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .vault import Config, ArtexError, now, read_note, write_note

SEED = Path(__file__).parent / "data" / "commands_seed.yaml"
NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,80}$")
UNVERIFIED_WARNING = ("UNVERIFIED: this command has not been confirmed in your tenant. Check that it exists "
                      "in your installed integration version and review its arguments before running it.")
APPROVAL_WARNING = ("STATE-CHANGING: this command acts on an endpoint or changes tenant data. It needs your "
                    "explicit approval, recorded as a Decision, before you run it. ARTEX-IR never runs it.")


def folder(cfg: Config) -> Path:
    return cfg.vault / "KB" / "Commands"


def _body(c: dict) -> str:
    lines = [f"# !{c['name']}", "", c.get("purpose", ""), "",
             "> [!warning] Argument list is partial",
             "> Only arguments that were checked are listed. Confirm the full list in your tenant.", "",
             "## Arguments", ""]
    lines += [f"- `{a}`" for a in c.get("arguments", [])] or ["- none recorded"]
    lines += ["", "## Expected output", "", c.get("expected_output", "") or "Not recorded."]
    if c.get("risk_note"):
        lines += ["", "## Risk", "", c["risk_note"]]
    if c.get("doc_note"):
        lines += ["", "## Documentation note", "", c["doc_note"]]
    lines += ["", "## Analyst notes", ""]
    return "\n".join(lines)


def write(cfg: Config, c: dict, overwrite: bool = False) -> bool:
    if not NAME_RE.match(c["name"]):
        raise ArtexError("Command name must be letters, digits, '-' or '_'.")
    path = folder(cfg) / f"{c['name']}.md"
    if path.exists() and not overwrite:
        return False
    state = bool(c.get("state_changing", False))
    meta = {"type": "command-ref", "name": c["name"], "integration": c.get("integration", ""),
            "purpose": c.get("purpose", ""), "arguments": list(c.get("arguments", [])),
            "state_changing": state, "verified": bool(c.get("verified", False)),
            "verified_pack_version": c.get("verified_pack_version", ""),
            "verified_on": c.get("verified_on", ""), "doc_check": c.get("doc_check", "unchecked"),
            "source_url": c.get("source_url", ""),
            "tags": ["ir/command"] + (["ir/command/state-changing"] if state else [])}
    write_note(path, meta, _body(c))
    return True


def seed(cfg: Config) -> int:
    data = yaml.safe_load(SEED.read_text(encoding="utf-8"))
    count = 0
    for c in data["commands"]:
        c = {**data["defaults"].get(c.get("group", ""), {}), **c}
        count += write(cfg, c)
    return count


def get(cfg: Config, name: str) -> dict | None:
    name = name.lstrip("!").strip()
    if not NAME_RE.match(name):
        return None
    path = folder(cfg) / f"{name}.md"
    if not path.exists():
        return None
    meta, _ = read_note(path)
    return describe(meta)


def describe(meta: dict) -> dict:
    out = {k: meta.get(k) for k in ("name", "integration", "purpose", "arguments", "state_changing",
                                    "verified", "verified_pack_version", "doc_check", "source_url")}
    out["warnings"] = ([] if meta.get("verified") else [UNVERIFIED_WARNING]) + \
                      ([APPROVAL_WARNING] if meta.get("state_changing") else [])
    return out


def all_commands(cfg: Config) -> list[dict]:
    out = []
    for path in sorted(folder(cfg).glob("*.md")):
        meta, _ = read_note(path)
        if meta.get("type") == "command-ref":
            out.append(describe(meta))
    return out


def search(cfg: Config, query: str = "", unverified: bool = False, read_only: bool = False) -> list[dict]:
    words = query.lower().split()
    hits = []
    for c in all_commands(cfg):
        hay = f"{c['name']} {c['purpose']} {c['integration']} {' '.join(c['arguments'] or [])}".lower()
        if not all(w in hay for w in words):
            continue
        if unverified and c["verified"]:
            continue
        if read_only and c["state_changing"]:
            continue
        hits.append({k: c[k] for k in ("name", "purpose", "arguments", "state_changing", "verified")})
    return hits


def verify(cfg: Config, name: str, pack_version: str) -> dict:
    path = folder(cfg) / f"{name.lstrip('!')}.md"
    if not NAME_RE.match(name.lstrip("!")) or not path.exists():
        raise ArtexError(f"No reference note for command '{name}'.")
    meta, body = read_note(path)
    meta.update({"verified": True, "verified_pack_version": pack_version, "verified_on": now()[:10]})
    write_note(path, meta, body)
    return describe(meta)


def check_args(ref: dict, args: str) -> list[str]:
    """Argument names used that are not in the (partial) reference list."""
    used = re.findall(r"(?:^|\s)([A-Za-z_][\w-]*)=", args or "")
    known = set(ref.get("arguments") or [])
    return [a for a in used if a not in known and a not in ("using", "raw-response", "verbose")]
