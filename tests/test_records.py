import json
import re

import pytest
import yaml

from conftest import data
from artex_ir import cmdref, correlate, mitre, records, risk, scaffold
from artex_ir.vault import ArtexError, read_note

ID = "INC-SYN-001"


def test_incident_id_is_validated(cfg):
    for bad in ("../x", "a/b", "", "a b", "x" * 80):
        with pytest.raises(ArtexError):
            records.create_incident(cfg, bad, "t")


def test_ingest_builds_notes(incident):
    st = records.status(incident, ID)
    assert [e["kind"] for e in st["evidence"]] == ["xdr-incident", "xdr-endpoint", "dbot", "text"]
    assert st["evidence"][3]["injection_flags"] == 1
    assert st["iocs"]["count"] >= 6
    assert st["timeline"]["events"] == 4
    assert st["timeline"]["gaps"][0]["minutes"] == 106
    assert st["lint"] == []
    ip_meta, _ = read_note(incident.vault / "IOCs" / "ip-203.0.113.77.md")
    assert ip_meta["value"] == "203[.]0[.]113[.]77" and ip_meta["dbot_label"] == "Suspicious"
    sha, _ = read_note(next((incident.vault / "IOCs").glob("sha256-3b7e*.md")))
    assert sha["dbot_conflict"] is True


def test_duplicate_and_empty_evidence_rejected(incident):
    with pytest.raises(ArtexError):
        records.ingest(incident, ID, data("03_dbot_scores.json"))
    with pytest.raises(ArtexError):
        records.ingest(incident, ID, "   ")


def test_confirmed_finding_requires_evidence(incident):
    with pytest.raises(ArtexError):
        records.add_finding(incident, ID, "x", "confirmed")
    with pytest.raises(ArtexError):
        records.add_finding(incident, ID, "x", "confirmed", evidence=["E-099"])
    f = records.add_finding(incident, ID, "x", "suspected")
    with pytest.raises(ArtexError):
        records.update_finding(incident, ID, f["finding"], status="confirmed")
    records.update_finding(incident, ID, "F-001", status="confirmed", add_evidence=["E-001"])
    meta, body = read_note(records.Incident(incident, ID).resolve("finding", "F-001"))
    assert meta["status"] == "confirmed" and "ir/status/confirmed" in meta["tags"]
    assert "suspected → confirmed" in body


def test_invalid_status_rejected(incident):
    with pytest.raises(ArtexError):
        records.add_finding(incident, ID, "x", "probably")


def test_mitre_ids_must_exist(incident):
    with pytest.raises(ArtexError):
        records.add_finding(incident, ID, "x", "suspected", techniques=["T9999"])
    records.add_finding(incident, ID, "ps", "confirmed", evidence=["E-001"], techniques=["t1059.001"])
    note, _ = read_note(incident.vault / "KB" / "MITRE" / "T1059.001.md")
    assert "PowerShell" in note["name"] and "execution" in note["tactics"]
    res = mitre.validate(["T1059.001", "T0000", "TA0002"])
    assert [r["valid"] for r in res] == [True, False, False]
    assert mitre.search("ingress tool transfer")[0]["id"] == "T1105"


def test_command_reference_gates_recommendations(incident):
    with pytest.raises(ArtexError):
        records.recommend_command(incident, ID, "xdr-made-up-command")
    r = records.recommend_command(incident, ID, "xdr-get-endpoints", "hostname=HOST-001 bogus_arg=1")
    assert r["state"] == "recommended" and r["verified"] is False
    assert any("UNVERIFIED" in w for w in r["warnings"])
    assert r["arguments_not_in_reference"] == ["bogus_arg"]
    cmdref.verify(incident, "xdr-get-endpoints", "6.1.2")
    assert cmdref.get(incident, "xdr-get-endpoints")["warnings"] == []


def test_state_changing_command_needs_recorded_approval(incident):
    r = records.recommend_command(incident, ID, "xdr-endpoint-isolate", "endpoint_id=abc")
    assert r["state"] == "needs-approval" and r["state_changing"]
    with pytest.raises(ArtexError):
        records.mark_command(incident, ID, r["command_id"], "run")
    records.add_decision(incident, ID, "containment-approval", "Approved by analyst.", command=r["command_id"])
    assert records.mark_command(incident, ID, r["command_id"], "run")["state"] == "run"


def test_seed_has_no_duplicates_and_keeps_user_edits(cfg):
    seed = yaml.safe_load(cmdref.SEED.read_text(encoding="utf-8"))["commands"]
    names = [c["name"] for c in seed]
    assert len(names) == len(set(names))
    assert all(not c.get("verified") for c in seed)
    assert len(cmdref.all_commands(cfg)) == len(names)
    cmdref.verify(cfg, "xdr-get-endpoints", "6.1.2")
    scaffold.init_vault(cfg)                       # re-running must not reset the verified flag
    assert cmdref.get(cfg, "xdr-get-endpoints")["verified"] is True
    isolate = cmdref.get(cfg, "xdr-endpoint-isolate")
    assert isolate["state_changing"] and any("STATE-CHANGING" in w for w in isolate["warnings"])


def test_assessment_history_is_preserved(incident):
    records.add_assessment(incident, ID, "medium", "low", "First view.")
    records.add_assessment(incident, ID, "high", "medium", "Revised view.")
    inc = records.Incident(incident, ID)
    assert [m["revision"] for _, m, _ in inc.notes("assessment")] == [1, 2]
    assert "First view." in inc.notes("assessment")[0][2]
    assert inc.meta()["severity"] == "high"


def test_timeline_rules_and_round_trip(incident):
    with pytest.raises(ArtexError):
        records.add_timeline_event(incident, ID, "2026-11-30T08:00:00Z", "x", certainty="confirmed")
    with pytest.raises(ArtexError):
        records.add_timeline_event(incident, ID, "yesterday-ish", "x")
    r = records.add_timeline_event(incident, ID, "2026-11-30 08:14:00", "User opened | attachment", "", "suspected")
    assert r["timezone_assumed_utc"] is True
    events = records.load_events(records.Incident(incident, ID))
    assert events[0]["event"] == "User opened | attachment"
    assert [e["time"] for e in events] == sorted(e["time"] for e in events)
    assert events[1]["source"] == "[[INC-SYN-001-E-001]]"
    records.add_timeline_event(incident, ID, "2026-11-30 08:14:00", "User opened | attachment")
    assert len(records.load_events(records.Incident(incident, ID))) == 5      # no duplicate


def test_hub_keeps_analyst_notes_and_canvas_is_valid(incident):
    inc = records.Incident(incident, ID)
    meta, body = read_note(inc.hub)
    body = body.replace("## Analyst notes\n", "## Analyst notes\n\nMy own note.\n")
    from artex_ir.vault import write_note
    write_note(inc.hub, meta, body)
    records.add_finding(incident, ID, "ps", "confirmed", evidence=["E-001"], techniques=["T1059.001"])
    _, body = read_note(inc.hub)
    assert "My own note." in body and "INC-SYN-001-F-001" in body
    assert body.count(records.AUTO_START) == 1
    canvas = json.loads(inc.canvas_path.read_text(encoding="utf-8"))
    files = [n["file"] for n in canvas["nodes"] if n["type"] == "file"]
    assert all((incident.vault / f).exists() for f in files)
    node_ids = {n["id"] for n in canvas["nodes"]}
    assert canvas["edges"] and all(e["fromNode"] in node_ids and e["toNode"] in node_ids for e in canvas["edges"])


def test_ioc_notes_are_shared_across_incidents(incident):
    records.create_incident(incident, "INC-SYN-002", "Second incident")
    r = records.ingest(incident, "INC-SYN-002", "Beacon to 203.0.113.77 seen on host: SRV-APP-0007")
    hit = r["iocs_seen_in_other_incidents"]
    assert hit and hit[0]["other_incidents"] == [ID]
    meta, _ = read_note(incident.vault / "IOCs" / "ip-203.0.113.77.md")
    assert meta["incidents"] == ["[[INC-SYN-001]]", "[[INC-SYN-002]]"]
    prior = correlate.correlate(incident, "INC-SYN-002")["iocs_seen_in_prior_incidents"]
    assert prior[0]["incidents"] == [ID]


def test_correlation(incident):
    records.add_finding(incident, ID, "ps", "confirmed", evidence=["E-001"], techniques=["T1059.001"])
    records.add_finding(incident, ID, "exec?", "unknown")
    c = correlate.correlate(incident, ID)
    assert any(e["entity"] == "HOST-001" and len(e["evidence"]) >= 2 for e in c["entities_in_multiple_evidence"])
    assert any(i["ioc"] == "203[.]0[.]113[.]77" for i in c["iocs_in_multiple_evidence"])
    assert any(x["type"] == "dbot-vendors-conflict" for x in c["contradictions"])
    assert c["findings_without_evidence"][0]["status"] == "unknown"
    assert "INC-SYN-001-E-002" in c["evidence_not_cited_by_any_finding"]
    assert "T1105" in c["source_reported_techniques_not_mapped"]
    assert c["evidence_with_injection_flags"] == ["INC-SYN-001-E-004"]


def test_endpoint_state_change_is_surfaced(incident):
    changed = data("02_xdr_get_endpoints.md").replace("AGENT_UNISOLATED", "AGENT_ISOLATED")
    records.ingest(incident, ID, changed)
    c = correlate.correlate(incident, ID)
    assert any(x["type"] == "endpoint-state-differs" and x["entity"] == "HOST-001" for x in c["contradictions"])


def test_risk_scoring_reports_ranges_for_unknowns(incident):
    m = risk.load_matrix(incident)
    full = risk.score(m, {k: "3" for k in m["factors"]})
    assert full["severity"] == "critical" and full["unknown_factors"] == []
    none = risk.score(m, {})
    assert none["severity"] == "low..critical" and len(none["unknown_factors"]) == len(m["factors"])
    part = risk.score(m, {"malicious_activity": "3", "spread": "1"})
    assert part["severity_floor"] != part["severity_ceiling"]
    with pytest.raises(ArtexError):
        risk.score(m, {"made_up": "1"})
    conf = risk.confidence([{"status": "confirmed"}, {"status": "unknown"}], {"dbot", "xdr-incident"})
    assert conf["confidence"] == "medium"


def test_closure_gate(incident):
    with pytest.raises(ArtexError):
        records.set_status(incident, ID, "closed")
    records.add_finding(incident, ID, "ps", "confirmed", evidence=["E-001"])
    gap = records.add_finding(incident, ID, "exec?", "unknown")
    records.add_assessment(incident, ID, "medium", "medium", "Summary.")
    check = records.closure_check(incident, ID)
    assert not check["ready"]
    assert any("gaps" in c["check"] and not c["passed"] for c in check["checks"])
    records.add_decision(incident, ID, "closure", "Closing: contained and remediated.")
    with pytest.raises(ArtexError):
        records.set_status(incident, ID, "closed")                 # gap still open
    records.add_decision(incident, ID, "accept-gap", "Cannot be determined; accepted.", finding=gap["finding"])
    assert records.closure_check(incident, ID)["ready"]
    assert records.set_status(incident, ID, "closed")["status"] == "closed"


def test_high_severity_needs_containment_decision(incident):
    records.add_finding(incident, ID, "ps", "confirmed", evidence=["E-001"])
    records.add_assessment(incident, ID, "high", "medium", "Summary.")
    checks = {c["check"]: c["passed"] for c in records.closure_check(incident, ID)["checks"]}
    assert not checks["High/critical severity has a recorded containment decision"]


def test_lint_catches_hand_edits(incident):
    records.add_finding(incident, ID, "ps", "confirmed", evidence=["E-001"])
    inc = records.Incident(incident, ID)
    path = inc.resolve("finding", "F-001")
    text = path.read_text(encoding="utf-8")
    path.write_text(text.replace("- '[[INC-SYN-001-E-001]]'", "- '[[INC-SYN-001-E-777]]'")
                    .replace("status: confirmed", "status: definitely"), encoding="utf-8")
    problems = records.lint(incident, ID)["problems"]
    assert any("E-777" in p for p in problems) and any("invalid status" in p for p in problems)


def test_active_incident_and_resume(incident):
    records.create_incident(incident, "INC-OLD", "older")
    records.add_finding(incident, ID, "later activity", "suspected")
    assert records.active_incident(incident) == ID
    # A fresh Config (new session) sees the same state from disk.
    from artex_ir.vault import Config
    again = records.status(Config.load(incident.root), ID)
    assert len(again["evidence"]) == 4 and again["findings"][0]["title"] == "later activity"


def test_vault_can_live_inside_an_existing_obsidian_vault(tmp_path):
    from artex_ir.vault import Config
    outer = tmp_path / "Personal Vault"
    (outer / ".obsidian").mkdir(parents=True)
    (outer / ".obsidian" / "app.json").write_text("{}", encoding="utf-8")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "artex-ir.yaml").write_text(
        f"vault_path: '{(outer / 'ARTEX-IR').as_posix()}'\n", encoding="utf-8")
    cfg = Config.load(tmp_path)
    out = scaffold.init_vault(cfg)
    assert out["nested"] and cfg.obsidian_root == outer and cfg.vault_folder == "ARTEX-IR"
    assert not (cfg.vault / ".obsidian").exists()                       # host vault settings untouched
    assert (outer / ".obsidian" / "app.json").read_text(encoding="utf-8") == "{}"
    base = yaml.safe_load((cfg.vault / "Dashboards" / "Incidents.base").read_text(encoding="utf-8"))
    assert base["filters"]["and"][0] == 'file.inFolder("ARTEX-IR")'
    records.create_incident(cfg, ID, "nested")
    records.ingest(cfg, ID, data("03_dbot_scores.json"))
    records.add_finding(cfg, ID, "x", "confirmed", evidence=["E-001"])
    canvas = json.loads(records.Incident(cfg, ID).canvas_path.read_text(encoding="utf-8"))
    files = [n["file"] for n in canvas["nodes"] if n["type"] == "file"]
    assert files and all(f.startswith("ARTEX-IR/") and (outer / f).exists() for f in files)


def test_local_config_overrides_shared(tmp_path):
    from artex_ir.vault import Config
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "artex-ir.yaml").write_text(
        "vault_path: vault\nsanitize:\n  internal_domains: [shared.example]\n  extra_terms: [Shared]\n", encoding="utf-8")
    (tmp_path / "config" / "artex-ir.local.yaml").write_text(
        'vault_path: "elsewhere/ARTEX-IR"\nsanitize:\n  known_hostnames: [WS-LOCAL-01]\n', encoding="utf-8")
    cfg = Config.load(tmp_path)
    assert cfg.vault == tmp_path / "elsewhere" / "ARTEX-IR"
    assert cfg.settings["sanitize"]["known_hostnames"] == ["WS-LOCAL-01"]
    assert cfg.settings["sanitize"]["internal_domains"] == ["shared.example"]   # kept from the shared file


def test_published_files_name_no_local_path():
    """Agent definitions and the shared config must not carry a machine-specific vault path."""
    from conftest import ROOT
    texts = [p.read_text(encoding="utf-8") for p in (ROOT / ".claude" / "agents").glob("*.md")]
    texts.append((ROOT / "config" / "artex-ir.yaml").read_text(encoding="utf-8"))
    assert not any(re.search(r"\b[A-Za-z]:[/\\]", t) for t in texts)
