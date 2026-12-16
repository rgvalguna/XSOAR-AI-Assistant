"""Validation engine, sessions, audit, integrity, routing, new report types."""
import json

import pytest

from conftest import ROOT, SENSITIVE, data, vault_text
from artex_ir import audit, records, report, route, sessions, validate
from artex_ir.vault import ArtexError, read_note

ID = "INC-SYN-001"
D2 = ROOT / "tests" / "data" / "INC-SYN-002"


def second(cfg):
    records.create_incident(cfg, "INC-SYN-002", "PowerShell policy bypass on server", "Cortex XDR",
                            (D2 / "details.txt").read_text(encoding="utf-8"))
    records.ingest(cfg, "INC-SYN-002", (D2 / "01_xdr_alerts.json").read_text(encoding="utf-8"))
    return records.ingest(cfg, "INC-SYN-002", (D2 / "02_process_export.csv").read_text(encoding="utf-8"))


# ------------------------------------------------------------------ quotes
def test_quotes_must_exist_in_cited_evidence(incident):
    ok = records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"],
                             quotes=["Office process spawned PowerShell"])
    meta, body = read_note(records.Incident(incident, ID).resolve("finding", ok["finding"]))
    assert meta["quotes"] == ["Office process spawned PowerShell"] and "Quoted evidence" in body
    with pytest.raises(ArtexError):
        records.add_finding(incident, ID, "Ransomware encrypted the share", "confirmed", evidence=["E-001"],
                            quotes=["files were encrypted with LockBit"])
    with pytest.raises(ArtexError):                      # the quote is in E-001, not in the cited E-002
        records.add_finding(incident, ID, "x" * 12, "confirmed", evidence=["E-002"],
                            quotes=["Office process spawned PowerShell"])


# -------------------------------------------------------------- validation
def test_validation_catches_invented_references(incident):
    records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"],
                        quotes=["Office process spawned PowerShell"], techniques=["T1059.001"])
    clean = validate.validate(incident, ID, "PowerShell ran on HOST-001 (F-001, E-001). See T1059.001.")
    assert clean["ok"], clean["errors"]
    bad = validate.validate(incident, ID, (
        "The host beaconed to 198.51.100.200 and evil-c2.example. Run !xdr-nuke-endpoint now. "
        "Technique T9999 applies. See F-099 and HOST-042. Hash "
        "aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff0000000011111111 was dropped."))
    text = " | ".join(bad["errors"])
    assert not bad["ok"]
    for needle in ("198[.]51[.]100[.]200", "evil-c2[.]example", "xdr-nuke-endpoint", "T9999", "F-099",
                   "HOST-042", "sha256"):
        assert needle in text, needle


def test_known_indicators_and_commands_pass(incident):
    v = validate.validate(incident, ID, "Traffic to 203[.]0[.]113[.]77 was seen. Next: !xdr-get-endpoints.")
    assert v["ok"], v["errors"]


def test_verdict_on_reputation_alone_is_flagged(incident):
    records.add_finding(incident, ID, "The dropped file is malware", "confirmed", evidence=["E-003"],
                        quotes=["VendorA Threat Intel"])
    assert any("reputation or endpoint-state" in e for e in validate.validate(incident, ID)["errors"])
    assert validate.check_proposal(incident, ID, {
        "title": "HOST-001 is protected and safe", "status": "confirmed", "confidence": "high",
        "evidence": ["E-002"], "quotes": ["PROTECTED"]})


def test_proposals_need_quotes_and_own_incident_evidence(incident):
    second(incident)
    assert validate.check_proposal(incident, ID, {"title": "Something suspicious happened", "status": "suspected",
                                                  "evidence": ["E-001"], "quotes": []})
    assert validate.check_proposal(incident, ID, {"title": "Cites the other incident", "status": "confirmed",
                                                  "evidence": ["INC-SYN-002-E-001"], "quotes": ["powershell.exe"]})
    assert validate.check_proposal(incident, ID, {
        "title": "PowerShell was spawned by an Office process", "status": "confirmed", "confidence": "high",
        "evidence": ["E-001"], "quotes": ["Office process spawned PowerShell"]}) == []
    assert validate.check_proposal(incident, ID, {"title": "Whether the payload executed", "status": "unknown",
                                                  "evidence": [], "quotes": []}) == []


def test_report_refuses_unvalidated_narrative(incident):
    records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"])
    records.add_assessment(incident, ID, "medium", "medium", "PowerShell ran on HOST-001.", basis="malicious_activity=3")
    with pytest.raises(ArtexError) as exc:
        report.generate(incident, ID, "rapid", ["md"], "C2 at 198.51.100.200 was confirmed.")
    assert "198[.]51[.]100[.]200" in str(exc.value)
    out = report.generate(incident, ID, "rapid", ["md"], "C2 at 198.51.100.200 was confirmed.",
                          allow_unvalidated=True)
    assert out["validation_errors_overridden"]
    assert any(e["op"] == "report.generate" and e["detail"].get("validation_errors") for e in audit.read(incident, ID))


def test_severity_without_basis_warns(incident):
    records.add_assessment(incident, ID, "high", "low", "Alert severity was high.")
    assert any("scoring basis" in w for w in validate.validate(incident, ID)["warnings"])


def test_benign_disposition_needs_analyst_decision(incident):
    records.add_assessment(incident, ID, "low", "low", "Looks benign.", disposition="false-positive", basis="x")
    assert any("disposition decision" in e for e in validate.validate(incident, ID)["errors"])
    records.add_decision(incident, ID, "disposition", "False positive: approved admin script.")
    assert not any("disposition decision" in e for e in validate.validate(incident, ID)["errors"])


# ------------------------------------------------------ sessions, isolation
def test_records_cannot_cite_another_incident(incident):
    second(incident)
    with pytest.raises(ArtexError) as exc:
        records.add_finding(incident, ID, "Cross-incident citation", "confirmed", evidence=["INC-SYN-002-E-001"])
    assert "another incident" in str(exc.value)
    with pytest.raises(ArtexError):
        records.add_timeline_event(incident, ID, "2026-11-30T02:00:00Z", "x", "INC-SYN-002-E-001", "confirmed")


def test_incident_notes_do_not_mix(incident):
    second(incident)
    two = records.status(incident, "INC-SYN-002")
    assert len(two["evidence"]) == 2 and two["affected"]["hosts"] == ["HOST-001", "HOST-002"]
    one = records.status(incident, ID)
    assert all(e["id"].startswith(ID + "-") for e in one["evidence"])
    # tokens are per incident: HOST-001 means a different host in each
    m1 = json.dumps(records.Incident(incident, ID).mapping().data)
    m2 = json.dumps(records.Incident(incident, "INC-SYN-002").mapping().data)
    assert "WKS-FIN-0142" in m1 and "WKS-FIN-0142" not in m2 and "SRV-BKP-0003" in m2


def test_switch_and_history(incident):
    second(incident)
    assert records.active_incident(incident) == "INC-SYN-002"
    records.switch(incident, ID)
    assert records.active_incident(incident) == ID
    with pytest.raises(ArtexError):
        records.switch(incident, "INC-NOPE")
    records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"])
    h = sessions.history(incident, ID)
    types = [r["type"] for r in h["entries"]]
    assert types[0] == "incident" and types.count("evidence") == 4 and "finding" in types
    assert [r["time"] for r in h["entries"]] == sorted(r["time"] for r in h["entries"])
    assert h["audit"]["ok"]


def test_csv_ingestion_sanitizes_columns(incident):
    res = second(incident)
    assert res["kind"] == "csv"
    meta, body = read_note(records.Incident(incident, "INC-SYN-002").resolve("evidence", "E-002"))
    assert "SRV-BKP-0003" not in body and "svc_nightly" not in body and "HOST-001" in body
    assert "nightly-backup.ps1" in body


def test_screenshot_is_stored_not_shown(incident, tmp_path):
    png = tmp_path / "alert.png"
    png.write_bytes(b"\x89PNG\r\n\x1a\n" + b"fake image bytes " * 20)
    res = sessions.ingest_screenshot(incident, ID, png, "XDR causality view for WKS-FIN-0142 showing powershell.exe")
    meta, body = read_note(records.Incident(incident, ID).resolve("evidence", res["evidence"]))
    assert meta["kind"] == "screenshot" and "WKS-FIN-0142" not in body and "HOST-001" in body
    assert not list(incident.vault.rglob("*.png"))
    assert sessions.verify_integrity(incident, ID)["ok"]
    with pytest.raises(ArtexError):
        sessions.ingest_screenshot(incident, ID, png, "")            # description is mandatory
    with pytest.raises(ArtexError):
        sessions.ingest_screenshot(incident, ID, tmp_path / "notes.txt", "x")


def test_decisions_belong_to_the_analyst(incident):
    with pytest.raises(ArtexError):
        records.add_decision(incident, ID, "closure", "Closing.", decided_by="model")
    d = records.add_decision(incident, ID, "note", "Reviewed.")
    meta, _ = read_note(records.Incident(incident, ID).resolve("decision", d["decision"]))
    assert meta["decided_by"] == "human" and meta["recorded_via"] == "claude"


# --------------------------------------------------------- audit, integrity
def test_audit_chain_detects_tampering(incident):
    records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"])
    assert audit.verify(incident, ID) == {"ok": True, "files": [{"file": f"{ID}.jsonl", "entries": 6, "ok": True}]}
    ops = [e["op"] for e in audit.read(incident, ID)]
    assert ops == ["incident.create"] + ["evidence.ingest"] * 4 + ["finding.add"]
    log = incident.root / "audit" / f"{ID}.jsonl"
    assert not any(s.lower() in log.read_text(encoding="utf-8").lower() for s in SENSITIVE)
    lines = log.read_text(encoding="utf-8").splitlines()
    lines[2] = lines[2].replace("evidence.ingest", "evidence.deleted")
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = audit.verify(incident, ID)
    assert not result["ok"] and result["files"][0]["broken_at_line"] == 3
    log.write_text("\n".join(lines[:2] + lines[3:]) + "\n", encoding="utf-8")       # a removed line
    assert not audit.verify(incident, ID)["ok"]


def test_raw_evidence_integrity(incident):
    assert sessions.verify_integrity(incident, ID)["ok"]
    raw = records.Incident(incident, ID).rdir / "raw" / f"{ID}-E-002.txt"
    raw.write_text(raw.read_text(encoding="utf-8").replace("CONNECTED", "DISCONNECTED"), encoding="utf-8")
    check = sessions.verify_integrity(incident, ID)
    assert not check["ok"]
    assert {e["evidence"]: e["state"] for e in check["evidence"]}[f"{ID}-E-002"] == "MISMATCH"


def test_purge_needs_confirmation(incident):
    with pytest.raises(ArtexError):
        sessions.purge(incident, ID, raw=True)
    with pytest.raises(ArtexError):
        sessions.purge(incident, ID, confirm=True)
    out = sessions.purge(incident, ID, raw=True, confirm=True)
    assert out["raw_files_removed"] == 5
    check = sessions.verify_integrity(incident, ID)
    assert check["ok"] and all(e["state"] == "purged" for e in check["evidence"])
    assert len(records.status(incident, ID)["evidence"]) == 4            # sanitized notes untouched
    assert sessions.retention(incident)["policy"] == "keep indefinitely"


# ------------------------------------------------------------------ routing
def test_routing_is_conditional(cfg):
    records.create_incident(cfg, ID, "t")
    assert route.route(cfg, ID)["run"] == []
    records.ingest(cfg, ID, data("03_dbot_scores.json"))
    names = [r["agent"] for r in route.route(cfg, ID)["run"]]
    assert "ir-threat-intel" in names and "ir-triage" in names
    assert "ir-xdr-endpoint" not in names and "ir-malware" not in names and "ir-mitre" not in names


def test_routing_follows_progress(incident):
    names = {r["agent"] for r in route.route(incident, ID)["run"]}
    assert {"ir-triage", "ir-xdr-endpoint", "ir-malware", "ir-threat-intel", "ir-command-advisor"} <= names
    assert "ir-risk" not in names and "ir-evidence-validator" not in names
    for agent, ev in (("ir-xdr-endpoint", ["E-002"]), ("ir-threat-intel", ["E-003"]),
                      ("ir-malware", ["E-001", "E-004"]), ("ir-triage", ["E-001", "E-002", "E-003", "E-004"])):
        t = sessions.add_task(incident, ID, agent, "analyse", ev)
        sessions.complete_task(incident, ID, t["task"], "done", "ok", 1, 0)
    records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"])
    plan = route.route(incident, ID)
    names = {r["agent"] for r in plan["run"]}
    assert "ir-xdr-endpoint" not in names and "ir-malware" not in names
    assert {"ir-mitre", "ir-risk", "ir-evidence-validator"} <= names and plan["validator_required"]
    records.add_assessment(incident, ID, "medium", "medium", "PowerShell ran.", basis="x")
    records.recommend_command(incident, ID, "xdr-get-endpoints", "hostname=HOST-001")
    names = {r["agent"] for r in route.route(incident, ID)["run"]}
    assert "ir-risk" not in names and "ir-command-advisor" not in names
    skipped = {s["agent"]: s["reason"] for s in route.route(incident, ID)["skip"]}
    assert "waiting on" in skipped["ir-command-advisor"]
    with pytest.raises(ArtexError):
        sessions.add_task(incident, ID, "ir-exploit", "x")


# ------------------------------------------------------------------ reports
def test_spot_report_never_guesses(incident):
    md, _ = report.render_markdown(incident, ID, "spot")
    for label in ("**Case ID:** INC-SYN-001", "**WHAT:**", "**WHERE:** HOST-001", "**WHO:**", "**WHY:** Under Investigation",
                  "**HOW:** Under Investigation", "## Action Taken", "## Current Status", "## Recommendations"):
        assert label in md, label
    assert "2026-11-30T08:15:22Z to 2026-11-30T10:02:10Z" in md
    assert "**Incident Classification:** Under Investigation" in md
    md, _ = report.render_markdown(incident, ID, "spot", spot={"why": "Financial fraud lure (suspected)"})
    assert "**WHY:** Financial fraud lure (suspected)" in md
    with pytest.raises(ArtexError):
        report.render_markdown(incident, ID, "spot", spot={"whom": "x"})


def test_standard_assessment_has_every_field(incident):
    records.add_finding(incident, ID, "PowerShell spawned by Office", "confirmed", evidence=["E-001"],
                        techniques=["T1059.001"])
    records.add_finding(incident, ID, "Whether the dropped file executed", "unknown")
    records.recommend_command(incident, ID, "xdr-get-endpoints", "hostname=HOST-001")
    records.add_assessment(incident, ID, "medium", "medium", "PowerShell ran on HOST-001.",
                           impact="One workstation.", basis="malicious_activity=3 (F-001)",
                           classification="Malware execution via malicious document",
                           attack_vector="E-mail attachment opened by the user", attack_vector_status="suspected",
                           actions="Isolate HOST-001 (needs analyst approval).")
    md, ctx = report.render_markdown(incident, ID, "assessment")
    for heading in ("Incident ID", "Classification", "Severity", "Confidence level", "Executive summary",
                    "Affected endpoints and users", "Confirmed technical findings", "Suspected malicious activities",
                    "Detection and prevention outcomes", "Potential attack vector", "Potential scope of compromise",
                    "Indicators of Compromise", "MITRE ATT&CK mapping", "Security and operational impact",
                    "Immediate recommended actions", "Next recommended investigation command",
                    "Investigation gaps", "Preliminary disposition"):
        assert heading in md, heading
    assert "Malware execution via malicious document" in md and "(status: suspected)" in md
    assert "Detected (Reported) | 3" in md and "Prevented (Blocked) | 1" in md
    assert "Under Investigation" in md                       # scope was not established
    assert "!xdr-get-endpoints hostname=HOST-001" in md and "Whether the dropped file executed" in md
    assert "not the alert severity" in md
    assert ctx["disposition"] == "under-investigation"
    out = report.generate(incident, ID, "spot", ["md", "txt", "docx", "pdf", "json"])
    assert len(out["files"]) == 5


def test_no_sensitive_values_after_all_features(incident, tmp_path):
    second(incident)
    text = vault_text(incident).lower()
    for real in SENSITIVE + ["SRV-BKP-0003", "svc_nightly", "10.20.40.3", "SRV-NAS-0001"]:
        assert real.lower() not in text, real
