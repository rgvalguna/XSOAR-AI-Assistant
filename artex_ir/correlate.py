"""Evidence correlation: shared entities and IOCs, contradictions, unsupported or unused items."""
from __future__ import annotations

from .records import Incident, incident_iocs
from .vault import Config, links_in, read_note


def correlate(cfg: Config, iid: str) -> dict:
    inc = Incident(cfg, iid)
    evidence = [(m["id"], m) for _, m, _ in inc.notes("evidence")]
    findings = [m for _, m, _ in inc.notes("finding")]
    cited = {e for f in findings for e in links_in(f.get("evidence"))}

    entity_dir = inc.dir / "Entities"
    shared_entities = []
    for path in sorted(entity_dir.glob("*.md")) if entity_dir.exists() else []:
        meta, _ = read_note(path)
        ev = links_in(meta.get("evidence"))
        if len(ev) >= 2:
            shared_entities.append({"entity": meta.get("token"), "kind": meta.get("kind"), "evidence": ev})

    iocs = incident_iocs(inc)
    shared_iocs = [{"ioc": i["value"], "type": i["type"], "evidence": i["evidence"]}
                   for i in iocs if len(i["evidence"]) >= 2]
    prior = [{"ioc": i["value"], "type": i["type"], "note": i["name"], "incidents": i["other_incidents"]}
             for i in iocs if i["other_incidents"]]

    contradictions = []
    states: dict[str, dict[str, str]] = {}
    for eid, m in evidence:
        for line in m.get("endpoint_states", []) or []:
            host, _, rest = str(line).partition(" | ")
            states.setdefault(host, {})[eid] = rest
    for host, by_ev in states.items():
        if len(set(by_ev.values())) > 1:
            contradictions.append({"type": "endpoint-state-differs", "entity": host, "observations": by_ev,
                                   "note": "Status / isolation / operational status differ between evidence "
                                           "items. This may be a real change over time; check collection times."})
    for i in iocs:
        if i["dbot_conflict"]:
            contradictions.append({"type": "dbot-vendors-conflict", "ioc": i["value"],
                                   "vendors": i["dbot_vendors"]})

    reported = {t for _, m in evidence for t in m.get("reported_techniques", []) or []}
    mapped = {t for f in findings for t in links_in(f.get("techniques"))}
    return {
        "incident": iid,
        "entities_in_multiple_evidence": shared_entities,
        "iocs_in_multiple_evidence": shared_iocs,
        "iocs_seen_in_prior_incidents": prior,
        "contradictions": contradictions,
        "findings_without_evidence": [{"id": f["id"], "status": f.get("status"), "title": f.get("title")}
                                      for f in findings if not links_in(f.get("evidence"))],
        "confirmed_on_single_evidence": [{"id": f["id"], "title": f.get("title")} for f in findings
                                         if f.get("status") == "confirmed" and len(links_in(f.get("evidence"))) == 1],
        "evidence_not_cited_by_any_finding": [eid for eid, _ in evidence if eid not in cited],
        "source_reported_techniques_not_mapped": sorted(reported - mapped),
        "evidence_with_injection_flags": [eid for eid, m in evidence if m.get("injection_flags")],
    }
