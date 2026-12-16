"""Terminal chat for the local engine: `python -m artex_ir chat`.

Nothing typed or ingested here leaves this machine. The slash commands mirror the Claude Code
skills; anything else is a question answered from the active incident's record.
"""
from __future__ import annotations

import shlex
import sys

from .. import correlate, records, report, route as router, sessions, validate
from ..cli import read_clipboard
from ..vault import ArtexError, Config
from . import orchestrator

HELP = """Commands (the incident is the active one unless you /switch):
  /new <ID> <title...>        create an incident; add --clipboard to take details from the clipboard
  /ingest [--inbox <file>]    ingest evidence from the clipboard (default) or restricted/inbox/
  /triage                     first assessment of the active incident
  /analyze                    run the agents that are due, then validate
  /interpret                  same as /analyze, for reputation (DBot) output you just ingested
  /next                       recommend the next investigation command
  /timeline                   show the timeline and its gaps
  /gaps                       open questions, unsupported findings, contradictions
  /risk                       re-score severity and record a new assessment
  /spotreport [formats]       Spot Report (5W1H); formats like md,pdf
  /report [type] [formats]    rapid | technical | assessment | warroom | closure
  /brief [formats]            leadership briefing
  /closure                    closure checklist and validation (closing needs your /decide closure ...)
  /decide <kind> <text...>    record YOUR decision: containment-approval, containment-rejection,
                              disposition, accept-gap, closure, note   (add --command C-001 / --finding F-001)
  /status   /history   /switch <ID>   /list   /help   /quit
Anything else is a question about the active incident."""


def _p(text: str = "") -> None:
    print(text, flush=True)


def _findings(st: dict) -> None:
    for status in records.FINDING_STATUS:
        rows = [f for f in st["findings"] if f["status"] == status]
        if rows:
            _p(f"  {status.upper()}")
            for f in rows:
                short = f["id"].split("-")[-2] + "-" + f["id"].split("-")[-1]
                ev = ", ".join(e.split("-")[-2] + "-" + e.split("-")[-1] for e in f["evidence"])
                _p(f"    {short}  {f['title']}" + (f"  [{ev}]" if ev else ""))


def _show_status(cfg: Config, iid: str) -> None:
    st = records.status(cfg, iid)
    hub = st["incident"]
    _p(f"{iid}: {hub.get('title')}")
    _p(f"  status {hub.get('status')} | severity {hub.get('severity')} | confidence {hub.get('confidence')} | "
       f"{len(st['evidence'])} evidence | {st['iocs']['count']} IOCs | {st['timeline']['events']} timeline events")
    _findings(st)
    pending = [c for c in st["commands"] if c["state"] in ("recommended", "needs-approval", "approved")]
    for c in pending:
        _p(f"  PENDING {c['id'].split('-')[-2]}-{c['id'].split('-')[-1]}: {c['command_line']} ({c['state']})")


def _show_run(result: dict) -> None:
    for r in result.get("ran", []):
        line = f"  {r['agent']}: {r['state']}"
        if "accepted" in r:
            line += f", {len(r['accepted'])} recorded, {len(r['rejected'])} rejected by validation"
        if r.get("severity"):
            line += f", severity {r['severity']} (recorded {r['severity_recorded']}), confidence {r['confidence']}"
        if r.get("command_line"):
            line += f", next: {r['command_line']}"
        _p(line)
        for rej in r.get("rejected", [])[:5]:
            _p(f"      rejected: {rej['title']} ({'; '.join(rej['errors'][:2])})")
        for w in r.get("warnings", []):
            _p(f"      ! {w}")
    v = result.get("validation")
    if v:
        _p(f"  validation: {'ok' if v['ok'] else str(len(v['errors'])) + ' error(s)'}, {len(v['warnings'])} warning(s)")
        for e in v["errors"][:5]:
            _p(f"      error: {e}")
    if result.get("seconds") is not None:
        _p(f"  ({result.get('model_calls')} model calls, {result['seconds']} s, engine {result.get('engine')})")
    if result.get("note"):
        _p(f"  {result['note']}")


def _report(cfg, iid, llm, rtype: str, formats: str, audience: str = "") -> None:
    text, spot = orchestrator.narrative(cfg, iid, rtype, llm, audience)
    if not text:
        _p("  The local model's narrative did not pass validation; the report uses the recorded assessment instead.")
    out = report.generate(cfg, iid, rtype, [f for f in formats.split(",") if f], text, False, spot)
    _p(f"  {out['report']} written:")
    for f in out["files"]:
        _p(f"    {f}")
    for w in out.get("validation_warnings", [])[:4]:
        _p(f"    note: {w}")


def handle(cfg: Config, llm, line: str, state: dict) -> bool:
    """Run one line. Returns False to quit."""
    if not line.startswith("/"):
        iid = state.get("id") or records.active_incident(cfg)
        res = orchestrator.answer(cfg, iid, line, llm)
        _p(res["answer"])
        for e in res["unverified"][:5]:
            _p(f"  ! not found in the record: {e}")
        return True
    try:
        parts = shlex.split(line, posix=False)
    except ValueError:
        parts = line.split()
    cmd, args = parts[0].lower(), parts[1:]
    flags = {a for a in args if a.startswith("--")}

    def opt(name: str) -> str:
        return args[args.index(name) + 1] if name in args and args.index(name) + 1 < len(args) else ""

    if cmd in ("/quit", "/exit"):
        return False
    if cmd == "/help":
        _p(HELP)
        return True
    if cmd == "/list":
        for i in records.list_incidents(cfg):
            _p(f"  {i['id']}  {i['status']:<9} {i['severity']:<8} {i['title']}")
        return True
    if cmd == "/new":
        if len(args) < 2:
            raise ArtexError("Usage: /new <ID> <title...> [--clipboard]")
        title = " ".join(a for a in args[1:] if not a.startswith("--"))
        details = read_clipboard() if "--clipboard" in flags else ""
        res = records.create_incident(cfg, args[0], title, "", details)
        records.switch(cfg, args[0])
        state["id"] = args[0]
        _p(f"  Incident {res['incident']} created and active. Sanitized: {res['sanitized'] or 'no details given'}")
        return True
    if cmd == "/switch":
        res = records.switch(cfg, args[0] if args else "")
        state["id"] = res["active"]
        _show_status(cfg, res["active"])
        return True

    iid = state.get("id") or records.active_incident(cfg)
    state["id"] = iid
    if cmd == "/status":
        _show_status(cfg, iid)
    elif cmd == "/history":
        for row in sessions.history(cfg, iid)["entries"]:
            _p(f"  {row['time']}  {row['type']:<10} {row['id']}  {row['summary']}")
    elif cmd == "/ingest":
        inbox = opt("--inbox")
        if inbox:
            path = cfg.restricted / "inbox" / inbox.replace("\\", "/").split("/")[-1]
            if not path.is_file():
                raise ArtexError("That file is not in restricted/inbox/.")
            raw = path.read_text(encoding="utf-8", errors="replace")
        else:
            raw = read_clipboard()
        res = records.ingest(cfg, iid, raw)
        _p(f"  {res['evidence']} ingested ({res['kind']}). Sanitized: {res['sanitized_counts']}. "
           f"{res['ioc_count']} IOCs, {res['timeline_events_added']} timeline events.")
        if res["injection_flags"]:
            _p(f"  ! {len(res['injection_flags'])} line(s) look like instructions aimed at an AI or analyst.")
        for hit in res["iocs_seen_in_other_incidents"]:
            _p(f"  ! {hit['value']} was also seen in {', '.join(hit['other_incidents'])}")
    elif cmd in ("/triage", "/analyze", "/interpret"):
        _p("  Running the local engine; this can take a few minutes...")
        _show_run(orchestrator.run_step(cfg, iid, "triage" if cmd == "/triage" else "analyze", llm=llm))
        _show_status(cfg, iid)
    elif cmd == "/next":
        prev = records.ENGINE
        records.ENGINE = f"ollama:{llm.model}"
        try:
            r = orchestrator.run_command_advisor(cfg, iid, llm)
        finally:
            records.ENGINE = prev
        _p(f"  {r.get('command_line') or r.get('note')}")
        for w in r.get("warnings", []):
            _p(f"  ! {w}")
    elif cmd == "/timeline":
        res = records.build_timeline(cfg, iid)
        for e in res["events"]:
            _p(f"  {e['time']}  [{e['certainty']}] {e['event']}")
        for g in res["gaps"]:
            _p(f"  gap: {g['from']} -> {g['to']} ({g['minutes']} min)")
    elif cmd == "/gaps":
        st, c = records.status(cfg, iid), correlate.correlate(cfg, iid)
        for f in st["findings"]:
            if f["status"] in ("missing", "unknown") and not f["accepted"]:
                _p(f"  open: {f['title']}")
        for f in c["confirmed_on_single_evidence"]:
            _p(f"  single-source confirmed: {f['title']}")
        for x in c["contradictions"]:
            _p(f"  contradiction: {x['type']} {x.get('entity') or x.get('ioc')}")
        for e in c["evidence_not_cited_by_any_finding"]:
            _p(f"  evidence not used by any finding: {e}")
        for g in st["timeline"]["gaps"]:
            _p(f"  timeline gap: {g['minutes']} min from {g['from']}")
    elif cmd == "/risk":
        prev = records.ENGINE
        records.ENGINE = f"ollama:{llm.model}"
        try:
            _show_run({"ran": [orchestrator.run_risk(cfg, iid, llm)]})
        finally:
            records.ENGINE = prev
    elif cmd == "/spotreport":
        _report(cfg, iid, llm, "spot", args[0] if args else "md", "supervisors")
    elif cmd == "/report":
        rtype = args[0] if args and args[0] in report.TYPES else "technical"
        fmts = next((a for a in args if "," in a or a in report.FORMATS), "md")
        _report(cfg, iid, llm, rtype, fmts)
    elif cmd == "/brief":
        _report(cfg, iid, llm, "leadership", args[0] if args else "md", "leadership, non-technical")
    elif cmd == "/closure":
        chk, val = records.closure_check(cfg, iid), validate.validate(cfg, iid)
        for item in chk["checks"]:
            _p(f"  [{'x' if item['passed'] else ' '}] {item['check']}" + (f"  ({item['detail']})" if item["detail"] else ""))
        _p(f"  validation: {len(val['errors'])} error(s), {len(val['warnings'])} warning(s)")
        _p("  " + chk["note"])
    elif cmd == "/decide":
        if len(args) < 2 or args[0] not in records.DECISION_KINDS:
            raise ArtexError(f"Usage: /decide <{'|'.join(records.DECISION_KINDS)}> <your decision in words>")
        skip = {opt("--command"), opt("--finding")} - {""}
        text = " ".join(a for a in args[1:] if not a.startswith("--") and a not in skip)
        res = records.add_decision(cfg, iid, args[0], text, "analyst", opt("--command"), opt("--finding"))
        _p(f"  Recorded {res['decision']} ({res['kind']}).")
    else:
        _p("  Unknown command. /help lists them.")
    return True


def run(cfg: Config, iid: str | None = None, model: str = "") -> None:
    llm = orchestrator.client(cfg, model)
    info = orchestrator.check(cfg, model)
    if not info["model_installed"]:
        raise ArtexError(info["hint"])
    records.ENGINE = f"ollama:{llm.model}"
    state = {"id": iid}
    if iid:
        records.switch(cfg, iid)
    _p(f"ARTEX-IR local chat. Engine: Ollama {info['ollama_version']}, model {llm.model}, on this machine only.")
    _p("Type /help for commands, /quit to leave.")
    try:
        _show_status(cfg, state["id"] or records.active_incident(cfg))
    except ArtexError:
        _p("No incident yet. Start with: /new <ID> <title>")
    while True:
        try:
            line = input("\nartex-ir> ").strip()
        except (EOFError, KeyboardInterrupt):
            _p()
            break
        if not line:
            continue
        try:
            if not handle(cfg, llm, line, state):
                break
        except ArtexError as exc:
            _p(f"  {exc}")
        except Exception as exc:   # keep the session alive; never echo evidence
            _p(f"  Unexpected error: {type(exc).__name__}")
    sys.stdout.flush()
