import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from conftest import ROOT, SENSITIVE
from artex_ir import cli, records, report, scaffold
from artex_ir.vault import ArtexError

ID = "INC-SYN-001"
HOOK = ROOT / ".claude" / "hooks" / "guard_raw.py"


@pytest.fixture
def worked(incident):
    records.add_finding(incident, ID, "PowerShell launched by WINWORD.EXE", "confirmed", "high",
                        ["E-001"], ["T1059.001"], "Alert 910001 on HOST-001.")
    records.add_finding(incident, ID, "Second stage retrieved", "suspected", evidence=["E-001"])
    records.add_finding(incident, ID, "Whether updsvc.exe executed", "unknown")
    records.recommend_command(incident, ID, "xdr-xql-process-event-query", "endpoint_id=x")
    records.add_assessment(incident, ID, "high", "medium", "PowerShell ran on HOST-001.", impact="One workstation.")
    records.add_decision(incident, ID, "note", "Analyst reviewed alert 910001.")
    return incident


@pytest.mark.parametrize("rtype", list(report.TYPES))
def test_every_report_type_renders(worked, rtype):
    md, ctx = report.render_markdown(worked, ID, rtype, "Narrative paragraph.")
    assert "Narrative paragraph." in md
    assert "PowerShell launched by WINWORD.EXE" in md
    assert "{{" not in md and "{%" not in md
    assert "Whether updsvc.exe executed" in md          # unknowns are never dropped


def test_report_labels_evidence_status(worked):
    md, _ = report.render_markdown(worked, ID, "technical")
    for heading in ("Confirmed findings", "Suspected findings", "Analytical assumptions",
                    "Missing evidence", "Unknown"):
        assert heading in md
    assert "T1059.001" in md and "203[.]0[.]113[.]77" in md
    assert md.count("## 1. Summary") == 1 and "## Summary" not in md


def test_all_five_formats(worked):
    out = report.generate(worked, ID, "technical", ["md", "txt", "json", "docx", "pdf"])
    files = {Path(f).suffix: Path(f) for f in out["files"]}
    assert set(files) == {".md", ".txt", ".json", ".docx", ".pdf"}
    assert files[".pdf"].read_bytes()[:5] == b"%PDF-" and files[".pdf"].stat().st_size > 3000
    assert files[".docx"].read_bytes()[:2] == b"PK"
    data = json.loads(files[".json"].read_text(encoding="utf-8"))
    assert data["by_status"]["confirmed"][0]["evidence"] == ["INC-SYN-001-E-001"]
    txt = files[".txt"].read_text(encoding="utf-8")
    assert "[[" not in txt and "**" not in txt and "CONFIRMED FINDINGS" not in txt.split("\n")[0]
    import docx
    doc = docx.Document(str(files[".docx"]))
    assert any("PowerShell launched" in p.text for p in doc.paragraphs) and doc.tables
    for path in files.values():
        if path.suffix in (".md", ".txt", ".json"):
            text = path.read_text(encoding="utf-8").lower()
            assert not any(s.lower() in text for s in SENSITIVE)


def test_unknown_format_rejected(worked):
    with pytest.raises(ArtexError):
        report.generate(worked, ID, "rapid", ["html"])


def test_reidentified_report_stays_in_restricted(worked):
    out = report.generate(worked, ID, "executive", ["md", "txt"], reidentified=True)
    assert out["reidentified"] and "files" not in out
    rdir = records.Incident(worked, ID).rdir / "reports"
    text = next(rdir.glob("*.md")).read_text(encoding="utf-8")
    assert "WKS-FIN-0142" in text and "HOST-001" not in text
    assert not list((worked.vault / "Incidents" / ID).rglob("*Executive*"))


def test_bases_and_obsidian_config_are_well_formed(cfg):
    for name, text in scaffold.bases().items():
        doc = yaml.safe_load(text)
        assert doc["views"] and all(v["type"] == "table" and v["order"] for v in doc["views"])
        assert (cfg.vault / "Dashboards" / name).exists()
    core = json.loads((cfg.vault / ".obsidian" / "core-plugins.json").read_text(encoding="utf-8"))
    assert core["sync"] is False and core["bases"] and core["canvas"]
    home = (cfg.vault / "Home.md").read_text(encoding="utf-8")
    for embed in ("Incidents.base#Open", "Findings.base#Open gaps"):
        base, view = embed.split("#")
        assert embed in home
        assert any(v["name"] == view for v in yaml.safe_load(scaffold.bases()[base])["views"])


def test_cli_end_to_end(cfg, capsys):
    def run(*argv):
        code = cli.main(["--root", str(cfg.root), *argv])
        return code, json.loads(capsys.readouterr().out)

    code, out = run("new", "INC-9", "--title", "CLI test", "--file", str(ROOT / "tests/data/INC-SYN-001/details.txt"))
    assert code == 0 and out["incident"] == "INC-9"
    code, out = run("ingest", "INC-9", "--file", str(ROOT / "tests/data/INC-SYN-001/03_dbot_scores.json"))
    assert code == 0 and out["kind"] == "dbot"
    assert not any(s.lower() in json.dumps(out).lower() for s in SENSITIVE)
    code, out = run("status")
    assert code == 0 and out["incident"]["id"] == "INC-9"
    code, out = run("command", "recommend", "INC-9", "--name", "not-a-command")
    assert code == 1 and "not in the approved command reference" in out["error"]
    code, out = run("cmdref", "search", "isolate")
    assert {"xdr-endpoint-isolate", "xdr-endpoint-unisolate"} <= {c["name"] for c in out}
    code, out = run("cmdref", "search", "isolate", "--read-only")
    assert not any(c["state_changing"] for c in out)
    code, out = run("ingest", "INC-9", "--inbox", "../../config/artex-ir.yaml")
    assert code == 1                                   # inbox names cannot escape the inbox


# ------------------------------------------------------------------ guard hook
def load_hook():
    spec = importlib.util.spec_from_file_location("guard_raw", HOOK)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


BLOCKED = [
    ("Read", {"file_path": "restricted/INC-1/raw/E-001.txt"}),
    ("Read", {"file_path": "{root}/restricted/INC-1/mapping.json"}),
    ("Read", {"file_path": "{root}\\RESTRICTED\\INC-1\\reports\\x.md"}),
    ("Read", {"file_path": "vault/../restricted/INC-1/raw/a.txt"}),
    ("Edit", {"file_path": "restricted/README.txt"}),
    ("Grep", {"pattern": "password", "path": "restricted"}),
    ("Glob", {"pattern": "restricted/**/*.txt"}),
    ("Bash", {"command": "cat restricted/INC-1/raw/E-001.txt"}),
    ("Bash", {"command": "ls ./restricted/"}),
    ("Bash", {"command": "python -c \"print(open('restricted/INC-1/mapping.json').read())\""}),
    ("PowerShell", {"command": "Get-Content .\\restricted\\INC-1\\raw\\E-001.txt"}),
    ("PowerShell", {"command": "Get-Clipboard -Raw"}),
    ("Bash", {"command": "powershell -c Get-Clipboard"}),
]
ALLOWED = [
    ("Read", {"file_path": "vault/Incidents/INC-1/Evidence/INC-1-E-001.md"}),
    ("Read", {"file_path": "CLAUDE.md"}),
    ("Grep", {"pattern": "restricted", "path": "artex_ir"}),
    ("Glob", {"pattern": "vault/**/*.md"}),
    ("Bash", {"command": "python -m artex_ir ingest INC-1 --clipboard"}),
    ("Bash", {"command": "python -m artex_ir ingest INC-1 --inbox export.json"}),
    ("Bash", {"command": "python -m artex_ir report INC-1 --type executive --format pdf --reidentify"}),
    ("Bash", {"command": "python -m pytest -q"}),
    ("Bash", {"command": "git status"}),
]


@pytest.mark.parametrize("tool,args", BLOCKED)
def test_guard_blocks(tool, args, tmp_path):
    hook = load_hook()
    args = {k: v.replace("{root}", str(tmp_path)) for k, v in args.items()}
    assert hook.decide({"tool_name": tool, "tool_input": args, "cwd": str(tmp_path)}, str(tmp_path))


@pytest.mark.parametrize("tool,args", ALLOWED)
def test_guard_allows(tool, args, tmp_path):
    hook = load_hook()
    assert hook.decide({"tool_name": tool, "tool_input": args, "cwd": str(tmp_path)}, str(tmp_path)) is None


def test_guard_process_exit_codes(tmp_path):
    def call(event):
        return subprocess.run([sys.executable, str(HOOK)], input=json.dumps(event), text=True,
                              capture_output=True, env={**__import__("os").environ, "CLAUDE_PROJECT_DIR": str(tmp_path)})
    blocked = call({"tool_name": "Read", "tool_input": {"file_path": "restricted/X/raw/a.txt"}, "cwd": str(tmp_path)})
    assert blocked.returncode == 2 and "Blocked by ARTEX-IR" in blocked.stderr
    ok = call({"tool_name": "Read", "tool_input": {"file_path": "README.md"}, "cwd": str(tmp_path)})
    assert ok.returncode == 0 and ok.stderr == ""
