"""Conditional agent activation: which specialists are worth running now, and why.

Deterministic on purpose. The orchestrator (Claude Code session or the local engine) follows
this list instead of invoking every agent for every incident.
"""
from __future__ import annotations

from .records import Incident, incident_iocs, load_events
from .timeline import gaps
from .vault import Config, links_in

PROCESS_KINDS = {"xdr-incident", "xdr-alerts", "process", "csv", "forensic", "warroom"}
FORENSIC_KINDS = {"process", "eventlog", "forensic", "csv"}


def route(cfg: Config, iid: str) -> dict:
    inc = Incident(cfg, iid)
    hub = inc.meta()
    evidence = [m for _, m, _ in inc.notes("evidence")]
    findings = [m for _, m, _ in inc.notes("finding")]
    tasks = [m for _, m, _ in inc.notes("task")]
    assessments = [m for _, m, _ in inc.notes("assessment")]
    commands = [m for _, m, _ in inc.notes("command")]

    def covered(agent: str) -> set:
        return {e for t in tasks if t.get("agent") == agent and t.get("state") == "done"
                for e in links_in(t.get("evidence"))}

    def fresh(agent: str, kinds: set | None = None) -> list[str]:
        seen = covered(agent)
        return [m["id"] for m in evidence if m["id"] not in seen and (kinds is None or m.get("kind") in kinds)]

    def last_done(agent: str) -> str:
        return max((str(t.get("completed") or "") for t in tasks
                    if t.get("agent") == agent and t.get("state") == "done"), default="")

    run, skip = [], []

    def decide(agent: str, cond, reason: str, ev: list[str] | None = None, why_not: str = "nothing new for it"):
        (run if cond else skip).append({"agent": agent, "reason": reason if cond else why_not,
                                        **({"evidence": ev} if cond and ev else {})})

    if not evidence:
        return {"incident": iid, "run": [], "skip": [], "validator_required": False,
                "note": "No evidence yet. Ingest the first XSOAR output before delegating."}

    new_any = fresh("ir-triage")
    decide("ir-triage", not assessments or (new_any and not findings),
           "no assessment exists yet" if not assessments else "evidence but no findings", new_any,
           "an assessment already exists; specialists handle new evidence")
    ev = fresh("ir-xdr-endpoint", {"xdr-endpoint"})
    decide("ir-xdr-endpoint", bool(ev), "new endpoint records", ev)
    ev = fresh("ir-malware", PROCESS_KINDS)
    decide("ir-malware", bool(ev), "new alert, process or file activity", ev)
    ev = fresh("ir-forensics", FORENSIC_KINDS)
    events = load_events(inc)
    decide("ir-forensics", bool(ev) or (len(evidence) >= 2 and bool(gaps(events)) and not last_done("ir-forensics")),
           "new forensic artifacts" if ev else "timeline has gaps to examine", ev or [m["id"] for m in evidence])
    ev = fresh("ir-threat-intel", {"dbot"})
    prior = [i for i in incident_iocs(inc) if i["other_incidents"]]
    decide("ir-threat-intel", bool(ev) or (bool(prior) and not last_done("ir-threat-intel")),
           "new reputation results" if ev else "indicators also seen in earlier incidents", ev)

    unmapped = [f["id"] for f in findings if f.get("status") in ("confirmed", "suspected")
                and not links_in(f.get("techniques"))]
    reported = {t for m in evidence for t in m.get("reported_techniques", []) or []}
    mapped = {t for f in findings for t in links_in(f.get("techniques"))}
    decide("ir-mitre", bool(findings) and bool(unmapped or (reported - mapped)) and
           max((str(f.get("updated") or "") for f in findings), default="") > last_done("ir-mitre"),
           f"{len(unmapped)} finding(s) without techniques; {len(reported - mapped)} source-reported technique(s) unmapped",
           why_not="findings are mapped, or there are none yet")

    newest_finding = max((str(f.get("updated") or "") for f in findings), default="")
    last_assessed = str(assessments[-1].get("created")) if assessments else ""
    decide("ir-risk", bool(findings) and newest_finding > last_assessed,
           "findings changed since the last assessment", why_not="assessment is current")

    pending = [c["id"] for c in commands if c.get("state") in ("recommended", "needs-approval", "approved")]
    decide("ir-command-advisor", hub.get("status") != "closed" and not pending,
           "no investigation command is pending",
           why_not=f"waiting on {', '.join(pending)}" if pending else "incident is closed")

    decide("ir-evidence-validator", bool(findings) and newest_finding > last_done("ir-evidence-validator"),
           "findings changed since the last validation", why_not="validated since the last change")
    skip.append({"agent": "ir-report-writer", "reason": "runs only when a report is requested"})

    return {"incident": iid, "run": run, "skip": skip,
            "validator_required": any(r["agent"] == "ir-evidence-validator" for r in run),
            "note": "Run the listed agents only. Finish with ir-evidence-validator before recording an "
                    "assessment or generating a report."}
