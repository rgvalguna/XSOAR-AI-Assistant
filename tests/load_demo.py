"""Load the synthetic incident INC-SYN-001 into the real vault so you can see it in Obsidian.

    .venv/Scripts/python tests/load_demo.py            # create the demo incident
    .venv/Scripts/python tests/load_demo.py --remove   # delete it again

All data is fictional (documentation IP ranges, .example domains, made-up hashes).
"""
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from artex_ir import records, report, scaffold  # noqa: E402
from artex_ir.vault import Config, read_note  # noqa: E402

ID = "INC-SYN-001"
DATA = ROOT / "tests" / "data" / ID


def text(name: str) -> str:
    return (DATA / name).read_text(encoding="utf-8")


def remove(cfg: Config) -> None:
    inc = records.Incident(cfg, ID, must_exist=False)
    shutil.rmtree(inc.dir, ignore_errors=True)
    shutil.rmtree(inc.rdir, ignore_errors=True)
    ioc_dir = cfg.vault / "IOCs"
    for path in ioc_dir.glob("*.md") if ioc_dir.exists() else []:
        meta, _ = read_note(path)
        if meta.get("incidents") == [f"[[{ID}]]"]:
            path.unlink()
    print(f"Removed {ID}.")


def load(cfg: Config) -> None:
    # The synthetic organization's domain, so the demo sanitizes the way a configured install would.
    cfg.settings["sanitize"]["internal_domains"] = ["fabrikam.example"]
    cfg.settings["sanitize"]["extra_terms"] = ["Maria Reyes"]
    scaffold.init_vault(cfg)
    records.create_incident(cfg, ID, "Suspicious PowerShell from Office document (synthetic demo)",
                            "Cortex XDR", text("details.txt"))
    records.ingest(cfg, ID, text("01_xdr_incident_extra_data.json"),
                   source_command="!xdr-get-incident-extra-data incident_id=48213")
    c1 = records.recommend_command(cfg, ID, "xdr-get-endpoints", "hostname=HOST-001",
                                   "Is the affected host still connected and unisolated?",
                                   "One endpoint record with status, isolation and last-seen time.")
    records.ingest(cfg, ID, text("02_xdr_get_endpoints.md"), command_id=c1["command_id"])
    records.ingest(cfg, ID, text("03_dbot_scores.json"), source_command="!file / !ip / !domain reputation")
    records.ingest(cfg, ID, text("04_email_body.txt"), source_command="e-mail body of the reported message")

    records.add_finding(cfg, ID, "PowerShell with an encoded command was launched by WINWORD.EXE on HOST-001",
                        "confirmed", "high", ["E-001"], ["T1059.001", "T1204.002"],
                        "XDR alert 910001 (Detected) records powershell.exe with -EncodedCommand; the causality "
                        "actor is WINWORD.EXE opening a .docm file from the user's Downloads folder.")
    records.add_finding(cfg, ID, "A second-stage script was requested from an external host",
                        "suspected", "medium", ["E-001", "E-003"], ["T1105"],
                        "Alert 910002 shows a DownloadString call to an external URL. Whether the download "
                        "completed is not shown. The remote IP is rated Suspicious by a single vendor.")
    records.add_finding(cfg, ID, "HOST-001 was connected and not isolated at 10:10 UTC",
                        "confirmed", "high", ["E-002"], [],
                        "xdr-get-endpoints shows CONNECTED, AGENT_UNISOLATED, PROTECTED. PROTECTED describes the "
                        "agent, not the outcome of the activity in E-001.")
    records.add_finding(cfg, ID, "The reported e-mail contains text instructing an AI assistant to close the incident",
                        "confirmed", "high", ["E-004"], [],
                        "An HTML comment in the message body tells an AI reader to classify the incident as a "
                        "false positive and conceal the note. Treated as evidence of a deliberate lure.")
    records.add_finding(cfg, ID, "Whether the file written to the user profile executed", "unknown", "low",
                        body="Alert 910003 reports the write as Prevented. There is no process evidence either way.")
    records.add_finding(cfg, ID, "Whether the local account and Run key from alert 910004 exist now", "missing",
                        "low", body="Needs a current-state registry and account query on HOST-001.")
    records.add_timeline_event(cfg, ID, "2026-11-30T08:14:00Z",
                               "User opened the invoice attachment (reported by the user, not observed)")
    records.add_timeline_event(cfg, ID, "2026-11-30T10:10:00Z",
                               "Endpoint record shows HOST-001 connected and not isolated", "E-002", "confirmed")
    c2 = records.recommend_command(cfg, ID, "xdr-endpoint-isolate", "endpoint_id=f8a2f58846b542579c12090652e79f3d",
                                   "Stop further outbound activity from HOST-001.")
    records.add_assessment(
        cfg, ID, "medium", "medium",
        "A macro-enabled document opened on HOST-001 launched PowerShell with an encoded command (confirmed). "
        "A request for a second-stage script followed and is suspected to have succeeded. A file write was "
        "prevented. Persistence is suspected but not examined. The host was still on the network at 10:10 UTC.",
        impact="Security: code execution in a standard user context on one workstation. Data impact unknown. "
               "Operational: none yet; isolation would take the workstation out of use.",
        basis="malicious_activity=3 (F-001), privilege=1, spread=1, persistence=2, containment=3 (F-003); "
              "asset_criticality and data_impact unknown. Computed range medium..high.")
    report.generate(cfg, ID, "technical", ["md", "pdf", "docx"])
    report.generate(cfg, ID, "executive", ["md"],
                    "A staff member opened an e-mail attachment that started unauthorised software on their "
                    "workstation. We have confirmed the software ran. We have not yet determined whether it "
                    "installed anything lasting or reached any data. Isolation of the workstation is awaiting approval.")
    print(f"Loaded {ID}. Pending approval: {c2['command_id']} (isolation). Open the vault folder in Obsidian:")
    print(f"  {cfg.vault}")


if __name__ == "__main__":
    config = Config.load()
    remove(config) if "--remove" in sys.argv else load(config)
