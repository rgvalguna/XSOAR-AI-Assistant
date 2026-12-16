"""ARTEX-IR command line. Skills call this; output is JSON and never contains raw evidence."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from . import audit, cmdref, correlate, mitre, records, report, risk, route, scaffold, sessions, validate
from .vault import Config, ArtexError


def read_clipboard() -> str:
    if sys.platform == "win32":
        cmd = ["powershell", "-NoProfile", "-NonInteractive", "-Command",
               "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-Clipboard -Raw"]
    elif sys.platform == "darwin":
        cmd = ["pbpaste"]
    else:
        cmd = ["xclip", "-selection", "clipboard", "-o"]
    try:
        out = subprocess.run(cmd, capture_output=True, timeout=20, check=True).stdout
    except Exception:
        raise ArtexError("Could not read the clipboard. Use --inbox or --file instead.") from None
    return out.decode("utf-8", errors="replace")


def read_source(cfg: Config, args) -> str:
    chosen = [bool(args.clipboard), bool(args.file), bool(args.inbox), bool(args.stdin)]
    if sum(chosen) > 1:
        raise ArtexError("Choose one source: --clipboard, --inbox, --file or --stdin.")
    if args.clipboard:
        return read_clipboard()
    if args.stdin:
        return sys.stdin.read()
    if args.inbox:
        name = Path(args.inbox).name
        path = cfg.restricted / "inbox" / name
    elif args.file:
        path = Path(args.file)
    else:
        return ""
    if not path.is_file():
        raise ArtexError("Source file not found.")
    data = path.read_bytes()
    if len(data) > 20_000_000:
        raise ArtexError("Source file is larger than 20 MB; split it first.")
    for enc in ("utf-8-sig", "utf-16"):
        try:
            return data.decode(enc)
        except UnicodeError:
            continue
    return data.decode("latin-1")


def text_of(args, name: str) -> str:
    if getattr(args, f"{name}_stdin", False):
        return sys.stdin.read()
    return getattr(args, name, "") or ""


def csv(value: str | None) -> list[str]:
    return [v.strip() for v in (value or "").split(",") if v.strip()]


def add_source(p) -> None:
    p.add_argument("--clipboard", action="store_true", help="read from the system clipboard")
    p.add_argument("--inbox", help="file name inside restricted/inbox/")
    p.add_argument("--file", help="path to a file outside the project")
    p.add_argument("--stdin", action="store_true", help="read from standard input")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="artex_ir", description="ARTEX-IR incident response copilot")
    ap.add_argument("--root", help="project root (default: this checkout)")
    ap.add_argument("--engine", default="claude", help="which engine is writing (recorded on notes and in the audit log)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init-vault", help="create the Obsidian vault scaffold and seed the command reference")
    sub.add_parser("list", help="list incidents, most recently updated first")

    p = sub.add_parser("new", help="create an incident workspace")
    p.add_argument("id"); p.add_argument("--title", required=True); p.add_argument("--source", default="")
    p.add_argument("--severity", default="unknown"); add_source(p)

    p = sub.add_parser("ingest", help="sanitize and store evidence")
    p.add_argument("id"); add_source(p)
    p.add_argument("--kind", default="auto", choices=list(records.KIND_HINTS))
    p.add_argument("--screenshot", help="image file to register as evidence (stored, never shown to an AI)")
    p.add_argument("--description", default="", help="analyst description of the screenshot")
    p.add_argument("--source-command", default="", help="the command that produced this output")
    p.add_argument("--command-id", default="", help="C-00N this output answers")

    p = sub.add_parser("status", help="full incident state as JSON"); p.add_argument("id", nargs="?")

    p = sub.add_parser("finding", help="add or update a finding")
    fs = p.add_subparsers(dest="action", required=True)
    a = fs.add_parser("add"); a.add_argument("id"); a.add_argument("--title", required=True)
    a.add_argument("--status", required=True, choices=records.FINDING_STATUS)
    a.add_argument("--confidence", default="medium", choices=records.LEVELS)
    a.add_argument("--evidence", default=""); a.add_argument("--techniques", default="")
    a.add_argument("--body", default=""); a.add_argument("--body-stdin", action="store_true")
    a.add_argument("--quote", action="append", default=[],
                   help="verbatim text from the cited evidence note (repeatable)")
    u = fs.add_parser("update"); u.add_argument("id"); u.add_argument("finding")
    u.add_argument("--status", choices=records.FINDING_STATUS); u.add_argument("--confidence", choices=records.LEVELS)
    u.add_argument("--add-evidence", default=""); u.add_argument("--add-techniques", default="")
    u.add_argument("--note", default="")

    p = sub.add_parser("ioc", help="list or add IOCs")
    ios = p.add_subparsers(dest="action", required=True)
    a = ios.add_parser("list"); a.add_argument("id")
    a = ios.add_parser("add"); a.add_argument("id"); a.add_argument("--type", required=True)
    a.add_argument("--value", required=True); a.add_argument("--evidence", default="")

    p = sub.add_parser("timeline", help="add an event or rebuild the timeline")
    ts = p.add_subparsers(dest="action", required=True)
    a = ts.add_parser("add"); a.add_argument("id"); a.add_argument("--time", required=True)
    a.add_argument("--event", required=True); a.add_argument("--source", default="")
    a.add_argument("--certainty", default="suspected")
    a = ts.add_parser("build"); a.add_argument("id")

    p = sub.add_parser("command", help="record a recommended command or its outcome")
    cs = p.add_subparsers(dest="action", required=True)
    a = cs.add_parser("recommend"); a.add_argument("id"); a.add_argument("--name", required=True)
    a.add_argument("--args", default=""); a.add_argument("--purpose", default=""); a.add_argument("--expected", default="")
    a = cs.add_parser("mark"); a.add_argument("id"); a.add_argument("command_id")
    a.add_argument("--state", required=True, choices=["run", "skipped"]); a.add_argument("--note", default="")

    p = sub.add_parser("assess", help="record an assessment revision")
    p.add_argument("id"); p.add_argument("--severity", required=True); p.add_argument("--confidence", required=True)
    p.add_argument("--summary", default=""); p.add_argument("--summary-stdin", action="store_true")
    p.add_argument("--impact", default=""); p.add_argument("--basis", default="")
    p.add_argument("--classification", default=""); p.add_argument("--disposition", default="",
                                                                   choices=["", *records.DISPOSITIONS])
    p.add_argument("--attack-vector", default=""); p.add_argument("--attack-vector-status", default="unknown")
    p.add_argument("--scope", default=""); p.add_argument("--scope-status", default="unknown")
    p.add_argument("--actions", default="", help="immediate recommended actions")

    p = sub.add_parser("decision", help="record an analyst decision")
    p.add_argument("id"); p.add_argument("--kind", required=True, choices=records.DECISION_KINDS)
    p.add_argument("--text", required=True); p.add_argument("--analyst", default="analyst")
    p.add_argument("--command", default=""); p.add_argument("--finding", default="")

    p = sub.add_parser("set-status", help="open | contained | closed")
    p.add_argument("id"); p.add_argument("status"); p.add_argument("--override", action="store_true")

    p = sub.add_parser("cmdref", help="approved command reference")
    rs = p.add_subparsers(dest="action", required=True)
    a = rs.add_parser("search"); a.add_argument("query", nargs="*")
    a.add_argument("--unverified", action="store_true"); a.add_argument("--read-only", action="store_true")
    a = rs.add_parser("show"); a.add_argument("name")
    a = rs.add_parser("verify"); a.add_argument("name"); a.add_argument("--pack-version", required=True)
    a = rs.add_parser("add"); a.add_argument("name"); a.add_argument("--integration", required=True)
    a.add_argument("--purpose", required=True); a.add_argument("--arguments", default="")
    a.add_argument("--expected-output", default=""); a.add_argument("--state-changing", action="store_true")
    a.add_argument("--source-url", default=""); a.add_argument("--pack-version", default="")

    p = sub.add_parser("mitre", help="ATT&CK index")
    ms = p.add_subparsers(dest="action", required=True)
    a = ms.add_parser("validate"); a.add_argument("ids", nargs="+")
    a = ms.add_parser("search"); a.add_argument("query", nargs="+")
    ms.add_parser("update")

    p = sub.add_parser("risk", help="severity and confidence from the Severity Matrix")
    p.add_argument("id", nargs="?"); p.add_argument("--factor", action="append", default=[], metavar="NAME=0..3|?")
    p.add_argument("--matrix", action="store_true", help="print the factors and levels")

    p = sub.add_parser("correlate", help="cross-check evidence, findings and IOCs"); p.add_argument("id")
    p = sub.add_parser("closure-check", help="closure checklist"); p.add_argument("id")
    p = sub.add_parser("lint", help="validate vault records"); p.add_argument("id", nargs="?")

    p = sub.add_parser("switch", help="set the active incident"); p.add_argument("id")
    p = sub.add_parser("history", help="chronological record of an incident"); p.add_argument("id", nargs="?")
    p = sub.add_parser("route", help="which specialist agents to run now, and why"); p.add_argument("id", nargs="?")
    p = sub.add_parser("validate", help="check the record (and an optional narrative) against the evidence")
    p.add_argument("id", nargs="?"); p.add_argument("--narrative", default="")
    p.add_argument("--narrative-stdin", action="store_true")
    p = sub.add_parser("task", help="record a delegated agent task")
    tk = p.add_subparsers(dest="action", required=True)
    a = tk.add_parser("add"); a.add_argument("id"); a.add_argument("--agent", required=True, choices=list(records.AGENTS))
    a.add_argument("--objective", required=True); a.add_argument("--evidence", default="")
    a = tk.add_parser("done"); a.add_argument("id"); a.add_argument("task")
    a.add_argument("--state", default="done", choices=list(records.TASK_STATES[1:]))
    a.add_argument("--summary", default=""); a.add_argument("--summary-stdin", action="store_true")
    a.add_argument("--accepted", type=int, default=0); a.add_argument("--rejected", type=int, default=0)
    p = sub.add_parser("verify", help="re-hash raw evidence and check the audit chain"); p.add_argument("id", nargs="?")
    p = sub.add_parser("audit", help="show or verify the audit log")
    au = p.add_subparsers(dest="action", required=True)
    a = au.add_parser("verify"); a.add_argument("id", nargs="?")
    a = au.add_parser("show"); a.add_argument("id")
    sub.add_parser("retention", help="raw evidence past the configured retention period")
    p = sub.add_parser("purge", help="delete raw evidence and/or the pseudonym mapping of an incident")
    p.add_argument("id"); p.add_argument("--raw", action="store_true"); p.add_argument("--mapping", action="store_true")
    p.add_argument("--confirm", action="store_true")
    p = sub.add_parser("chat", help="local terminal chat on Ollama (no cloud)"); p.add_argument("id", nargs="?")
    p.add_argument("--model", default="")
    p = sub.add_parser("local", help="run one local-engine step on Ollama")
    p.add_argument("step", choices=["check", "triage", "analyze"]); p.add_argument("id", nargs="?")
    p.add_argument("--model", default="")
    p = sub.add_parser("report", help="generate a report")
    p.add_argument("id"); p.add_argument("--type", required=True, choices=list(report.TYPES))
    p.add_argument("--format", default="md", help="comma list: md,txt,json,docx,pdf")
    p.add_argument("--narrative", default=""); p.add_argument("--narrative-stdin", action="store_true")
    p.add_argument("--field", action="append", default=[], metavar="NAME=TEXT",
                   help="spot report field: what, where, when, who, why, how, action_taken, current_status, recommendations")
    p.add_argument("--allow-unvalidated", action="store_true",
                   help="generate even if validation finds errors (logged in the audit trail)")
    p.add_argument("--reidentify", action="store_true",
                   help="write a copy with real identifiers to restricted/ (not readable by Claude)")
    return ap


def run(args, cfg: Config):
    c = args.cmd
    if c == "init-vault":
        return scaffold.init_vault(cfg)
    if c == "list":
        return records.list_incidents(cfg)
    if c == "new":
        return records.create_incident(cfg, args.id, args.title, args.source, read_source(cfg, args), args.severity)
    if c == "ingest" and args.screenshot:
        return sessions.ingest_screenshot(cfg, args.id, Path(args.screenshot), args.description)
    if c == "ingest":
        return records.ingest(cfg, args.id, read_source(cfg, args), args.kind, args.source_command, args.command_id)
    if c == "status":
        return records.status(cfg, args.id or records.active_incident(cfg))
    if c == "finding":
        if args.action == "add":
            return records.add_finding(cfg, args.id, args.title, args.status, args.confidence,
                                       csv(args.evidence), csv(args.techniques), text_of(args, "body"), args.quote)
        return records.update_finding(cfg, args.id, args.finding, args.status, args.confidence,
                                      csv(args.add_evidence), csv(args.add_techniques), args.note)
    if c == "ioc":
        inc = records.Incident(cfg, args.id)
        if args.action == "list":
            return records.incident_iocs(inc)
        from . import iocs
        if args.type not in iocs.TYPES:
            raise ArtexError(f"IOC type must be one of: {', '.join(iocs.TYPES)}")
        ev = inc.resolve("evidence", args.evidence).stem if args.evidence else None
        result = records.upsert_ioc(inc, args.type, iocs.refang(args.value.strip()), ev)
        records.refresh(inc)
        return result
    if c == "timeline":
        if args.action == "add":
            return records.add_timeline_event(cfg, args.id, args.time, args.event, args.source, args.certainty)
        return records.build_timeline(cfg, args.id)
    if c == "command":
        if args.action == "recommend":
            return records.recommend_command(cfg, args.id, args.name, args.args, args.purpose, args.expected)
        return records.mark_command(cfg, args.id, args.command_id, args.state, args.note)
    if c == "assess":
        return records.add_assessment(cfg, args.id, args.severity, args.confidence, text_of(args, "summary"),
                                      args.impact, args.basis, args.classification, args.disposition,
                                      args.attack_vector, args.attack_vector_status, args.scope,
                                      args.scope_status, args.actions)
    if c == "decision":
        return records.add_decision(cfg, args.id, args.kind, args.text, args.analyst, args.command, args.finding)
    if c == "set-status":
        return records.set_status(cfg, args.id, args.status, args.override)
    if c == "cmdref":
        if args.action == "search":
            return cmdref.search(cfg, " ".join(args.query), args.unverified, args.read_only)
        if args.action == "show":
            ref = cmdref.get(cfg, args.name)
            if not ref:
                raise ArtexError(f"'{args.name}' is not in the approved command reference.")
            return ref
        if args.action == "verify":
            return cmdref.verify(cfg, args.name, args.pack_version)
        created = cmdref.write(cfg, {
            "name": args.name.lstrip("!"), "integration": args.integration, "purpose": args.purpose,
            "arguments": csv(args.arguments), "expected_output": args.expected_output,
            "state_changing": args.state_changing, "source_url": args.source_url,
            "verified": bool(args.pack_version), "verified_pack_version": args.pack_version,
            "doc_check": "added by analyst"})
        if not created:
            raise ArtexError("A reference note for that command already exists.")
        return cmdref.get(cfg, args.name)
    if c == "mitre":
        if args.action == "validate":
            return mitre.validate(args.ids)
        if args.action == "search":
            return mitre.search(" ".join(args.query))
        return mitre.update()
    if c == "risk":
        matrix = risk.load_matrix(cfg)
        if args.matrix or not args.id:
            return matrix
        factors = {}
        for item in args.factor:
            name, sep, value = item.partition("=")
            if not sep:
                raise ArtexError("Factors are written NAME=VALUE, e.g. --factor spread=1")
            factors[name.strip()] = value.strip()
        inc = records.Incident(cfg, args.id)
        findings = [m for _, m, _ in inc.notes("finding")]
        kinds = {m.get("kind") for _, m, _ in inc.notes("evidence")}
        return {**risk.score(matrix, factors), **risk.confidence(findings, kinds)}
    if c == "correlate":
        return correlate.correlate(cfg, args.id)
    if c == "closure-check":
        return records.closure_check(cfg, args.id)
    if c == "lint":
        return records.lint(cfg, args.id)
    def current() -> str:
        return getattr(args, "id", None) or records.active_incident(cfg)

    if c == "switch":
        return records.switch(cfg, args.id)
    if c == "history":
        return sessions.history(cfg, current())
    if c == "route":
        return route.route(cfg, current())
    if c == "validate":
        return validate.validate(cfg, current(), text_of(args, "narrative"))
    if c == "task":
        if args.action == "add":
            return sessions.add_task(cfg, args.id, args.agent, args.objective, csv(args.evidence))
        return sessions.complete_task(cfg, args.id, args.task, args.state, text_of(args, "summary"),
                                      args.accepted, args.rejected)
    if c == "verify":
        return sessions.verify_integrity(cfg, current())
    if c == "audit":
        return audit.verify(cfg, args.id) if args.action == "verify" else audit.read(cfg, args.id)
    if c == "retention":
        return sessions.retention(cfg)
    if c == "purge":
        return sessions.purge(cfg, args.id, args.raw, args.mapping, args.confirm)
    if c == "chat":
        from .local import chat
        return chat.run(cfg, args.id, args.model)
    if c == "local":
        from .local import orchestrator
        if args.step == "check":
            return orchestrator.check(cfg, args.model)
        return orchestrator.run_step(cfg, current(), args.step, args.model)
    if c == "report":
        spot = {}
        for item in args.field:
            name, sep, value = item.partition("=")
            if not sep:
                raise ArtexError("Spot fields are written NAME=TEXT, e.g. --field why=\"Unknown\"")
            spot[name.strip().lower()] = value.strip()
        return report.generate(cfg, args.id, args.type, csv(args.format), text_of(args, "narrative"),
                               args.reidentify, spot, args.allow_unvalidated)
    raise ArtexError(f"Unknown command {c}")


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass
    args = build_parser().parse_args(argv)
    records.ENGINE = args.engine
    try:
        result = run(args, Config.load(args.root))
    except ArtexError as exc:
        print(json.dumps({"error": str(exc)}, indent=2, ensure_ascii=False))
        return 1
    if result is not None:
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
    return 0
