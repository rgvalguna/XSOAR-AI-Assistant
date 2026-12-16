"""Agent tasks, investigation history, evidence integrity, screenshots, retention."""
from __future__ import annotations

import hashlib
import shutil
import time
from pathlib import Path

from . import audit, records
from .records import AGENTS, TASK_STATES, Incident
from .vault import ArtexError, Config, link, links_in, now, obsidian_uri, read_note, write_note

IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff"}


# ------------------------------------------------------------------- tasks
def add_task(cfg: Config, iid: str, agent: str, objective: str, evidence: list[str] | None = None) -> dict:
    inc = Incident(cfg, iid)
    if agent not in AGENTS:
        raise ArtexError(f"Unknown agent '{agent}'. Agents: {', '.join(AGENTS)}")
    ev = [link(inc.resolve("evidence", e).stem) for e in (evidence or []) if e.strip()]
    name = inc.next_name("task")
    meta = {"type": "task", "id": name, "incident": link(iid), "agent": agent, "objective": objective,
            "state": "running", "evidence": ev, "engine": records.ENGINE, "created": now(),
            "tags": ["ir/task", f"ir/agent/{agent}"]}
    path = inc.dir / "Tasks" / f"{name}.md"
    write_note(path, meta, f"# {name}: {agent}\n\n## Objective\n\n{objective.strip() or '_Not stated._'}\n")
    records.refresh(inc)
    audit.log(cfg, iid, "task.add", records.ENGINE, task=name, agent=agent)
    return {"task": name, "agent": agent, "uri": obsidian_uri(path)}


def complete_task(cfg: Config, iid: str, tid: str, state: str = "done", summary: str = "",
                  accepted: int = 0, rejected: int = 0) -> dict:
    inc = Incident(cfg, iid)
    if state not in TASK_STATES[1:]:
        raise ArtexError(f"State must be one of: {', '.join(TASK_STATES[1:])}")
    path = inc.resolve("task", tid)
    meta, body = read_note(path)
    meta.update({"state": state, "completed": now(), "proposals_accepted": accepted,
                 "proposals_rejected": rejected})
    if summary.strip():
        body = body.rstrip() + f"\n\n## Result\n\n{summary.strip()}\n"
    write_note(path, meta, body)
    records.refresh(inc)
    audit.log(cfg, iid, "task.complete", records.ENGINE, task=path.stem, state=state,
              accepted=accepted, rejected=rejected)
    return {"task": path.stem, "state": state}


# ----------------------------------------------------------------- history
def history(cfg: Config, iid: str) -> dict:
    """Chronological record of everything stored for an incident."""
    inc = Incident(cfg, iid)
    hub = inc.meta()
    rows = [{"time": hub.get("created"), "type": "incident", "id": iid, "summary": f"opened: {hub.get('title')}"}]
    for _, m, _ in inc.notes("evidence"):
        rows.append({"time": m.get("collected"), "type": "evidence", "id": m.get("id"),
                     "summary": f"{m.get('kind')} {m.get('source_command') or ''}".strip()})
    for _, m, _ in inc.notes("finding"):
        rows.append({"time": m.get("created"), "type": "finding", "id": m.get("id"),
                     "summary": f"[{m.get('status')}] {m.get('title')}"})
    for _, m, _ in inc.notes("command"):
        rows.append({"time": m.get("created"), "type": "command", "id": m.get("id"),
                     "summary": f"{m.get('command_line')} ({m.get('state')})"})
    for _, m, _ in inc.notes("task"):
        rows.append({"time": m.get("created"), "type": "task", "id": m.get("id"),
                     "summary": f"{m.get('agent')} ({m.get('state')})"})
    for _, m, _ in inc.notes("assessment"):
        rows.append({"time": m.get("created"), "type": "assessment", "id": m.get("id"),
                     "summary": f"severity {m.get('severity')}, confidence {m.get('confidence')}, "
                                f"{m.get('disposition', '')} ({m.get('engine', '')})"})
    for _, m, _ in inc.notes("decision"):
        rows.append({"time": m.get("created"), "type": "decision", "id": m.get("id"), "summary": m.get("kind")})
    reports = inc.dir / "Reports"
    for path in sorted(reports.glob("*.md")) if reports.exists() else []:
        m, _ = read_note(path)
        rows.append({"time": m.get("generated"), "type": "report", "id": path.stem,
                     "summary": m.get("report_type")})
    rows.sort(key=lambda r: str(r["time"]))
    return {"incident": iid, "title": hub.get("title"), "status": hub.get("status"),
            "entries": rows, "audit": audit.verify(cfg, iid)}


# ------------------------------------------------------------- screenshots
def ingest_screenshot(cfg: Config, iid: str, source: Path, description: str) -> dict:
    """Register an image as evidence. It is stored in restricted/ and never shown to an AI engine."""
    inc = Incident(cfg, iid)
    source = Path(source)
    if not source.is_file() or source.suffix.lower() not in IMAGE_EXT:
        raise ArtexError("Screenshot not found, or not an image file.")
    if not description.strip():
        raise ArtexError("A screenshot needs a description typed by the analyst: it is the only part "
                         "an AI engine will see.")
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    for _, m, _ in inc.notes("evidence"):
        if m.get("raw_sha256") == digest:
            raise ArtexError(f"This exact file was already ingested as {m.get('id')}.")
    name = inc.next_name("evidence")
    raw_dir = inc.rdir / "raw"
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{name}{source.suffix.lower()}").write_bytes(data)
    san = inc.sanitizer()
    clean, stats = san.sanitize(description)
    san.mapping.save()
    meta = {"type": "evidence", "id": name, "incident": link(iid), "kind": "screenshot",
            "source_command": "", "collected": now(), "raw_sha256": digest, "injection_flags": 0,
            "sanitized_counts": {k: v for k, v in stats.items() if v}, "iocs": [], "entities": [],
            "tags": ["ir/evidence", "ir/evidence/screenshot"]}
    body = (f"# {name} (screenshot)\n\n> [!note] Image not analysed\n> The image is kept in the restricted "
            "folder with its hash. An image cannot be sanitized, so no AI engine has viewed it. "
            "Everything below is the analyst's description.\n\n## Analyst description\n\n"
            f"{clean.strip()}\n\n## Analyst notes\n")
    path = inc.dir / "Evidence" / f"{name}.md"
    write_note(path, meta, body)
    inc.touch()
    records.refresh(inc)
    audit.log(cfg, iid, "evidence.screenshot", records.ENGINE, evidence=name)
    return {"evidence": name, "kind": "screenshot", "note": str(path), "uri": obsidian_uri(path)}


# --------------------------------------------------------------- integrity
def _raw_file(inc: Incident, name: str) -> Path | None:
    matches = sorted((inc.rdir / "raw").glob(f"{name}.*")) if (inc.rdir / "raw").exists() else []
    return matches[0] if matches else None


def verify_integrity(cfg: Config, iid: str) -> dict:
    """Re-hash every raw evidence file against the hash recorded when it was ingested."""
    inc = Incident(cfg, iid)
    results = []
    for _, m, _ in inc.notes("evidence"):
        name = m.get("id")
        raw = _raw_file(inc, name)
        if m.get("raw_purged"):
            state = "purged"
        elif raw is None:
            state = "raw-missing"
        else:
            state = "ok" if hashlib.sha256(raw.read_bytes()).hexdigest() == m.get("raw_sha256") else "MISMATCH"
        results.append({"evidence": name, "state": state})
    bad = [r for r in results if r["state"] in ("MISMATCH", "raw-missing")]
    return {"incident": iid, "ok": not bad, "evidence": results, "audit": audit.verify(cfg, iid)}


# --------------------------------------------------------------- retention
def retention(cfg: Config) -> dict:
    days = int((cfg.settings.get("retention") or {}).get("raw_days") or 0)
    cutoff = time.time() - days * 86400 if days else None
    rows = []
    for item in records.list_incidents(cfg):
        inc = Incident(cfg, item["id"])
        raw_dir = inc.rdir / "raw"
        files = [f for f in raw_dir.iterdir() if f.is_file()] if raw_dir.exists() else []
        overdue = [f for f in files if cutoff and f.stat().st_mtime < cutoff]
        rows.append({"incident": item["id"], "status": item["status"], "raw_files": len(files),
                     "past_retention": len(overdue)})
    return {"raw_days": days, "policy": "keep indefinitely" if not days else f"review raw evidence after {days} days",
            "incidents": rows, "note": "Nothing is deleted automatically. Use: purge <ID> --raw --confirm"}


def purge(cfg: Config, iid: str, raw: bool = False, mapping: bool = False, confirm: bool = False) -> dict:
    inc = Incident(cfg, iid)
    if not (raw or mapping):
        raise ArtexError("Say what to purge: --raw (raw evidence copies) and/or --mapping (pseudonym mapping).")
    if not confirm:
        raise ArtexError("Purging is irreversible. Re-run with --confirm after the analyst has agreed.")
    removed = 0
    if raw:
        raw_dir = inc.rdir / "raw"
        for f in list(raw_dir.iterdir()) if raw_dir.exists() else []:
            if f.is_file():
                f.unlink()
                removed += 1
        for path, m, body in inc.notes("evidence"):
            m["raw_purged"] = now()
            write_note(path, m, body)
        shutil.rmtree(inc.rdir / "reports", ignore_errors=True)
    if mapping:
        (inc.rdir / "mapping.json").unlink(missing_ok=True)
    audit.log(cfg, iid, "purge", records.ENGINE, raw=raw, mapping=mapping, files=removed)
    return {"incident": iid, "raw_files_removed": removed, "mapping_removed": mapping,
            "note": "Sanitized notes in the vault are unchanged. Without the mapping, reports can no longer "
                    "be re-identified." if mapping else "Sanitized notes in the vault are unchanged."}
