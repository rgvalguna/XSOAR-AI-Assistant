"""Guard hook: confinement of the specialist agents."""
import importlib.util
import json

import pytest

from conftest import ROOT

HOOK = ROOT / ".claude" / "hooks" / "guard_raw.py"
spec = importlib.util.spec_from_file_location("guard_raw", HOOK)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


@pytest.fixture
def project(tmp_path):
    vault = tmp_path / "Personal Vault" / "ARTEX-IR"
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "artex-ir.yaml").write_text(
        f'vault_path: "{vault.as_posix()}"   # comment\nrestricted_path: restricted\n', encoding="utf-8")
    (tmp_path / "state").mkdir()
    (tmp_path / "state" / "active-incident.txt").write_text("INC-A\n", encoding="utf-8")
    return tmp_path, vault


def ask(project, tool, args, agent="ir-malware"):
    root, _ = project
    event = {"tool_name": tool, "tool_input": args, "cwd": str(root)}
    if agent:
        event["agent_type"] = agent
    return guard.decide(event, str(root))


def test_specialists_read_only_their_incident(project):
    _, vault = project
    v = vault.as_posix()
    assert ask(project, "Read", {"file_path": f"{v}/Incidents/INC-A/Evidence/INC-A-E-001.md"}) is None
    assert ask(project, "Read", {"file_path": f"{v}\\incidents\\inc-a\\Findings\\x.md".replace("/", "\\")}) is None
    assert ask(project, "Grep", {"pattern": "powershell", "path": f"{v}/Incidents/INC-A"}) is None
    assert ask(project, "Glob", {"pattern": "*.md", "path": f"{v}/KB/Commands"}) is None
    assert ask(project, "Read", {"file_path": f"{v}/IOCs/ip-203.0.113.77.md"}) is None
    for blocked in (f"{v}/Incidents/INC-B/Evidence/INC-B-E-001.md",       # another incident
                    f"{v}/Incidents/INC-A/../INC-B/Findings/x.md",         # traversal
                    f"{vault.parent.as_posix()}/Gitlab SSH.md",            # the analyst's private notes
                    f"{v}/Home.md", "CLAUDE.md", "config/artex-ir.yaml", "restricted/INC-A/mapping.json"):
        assert ask(project, "Read", {"file_path": blocked}), blocked
    assert ask(project, "Grep", {"pattern": "password"})                   # no path = whole project
    assert ask(project, "Glob", {"pattern": "../INC-B/**", "path": f"{v}/Incidents/INC-A"})


@pytest.mark.parametrize("tool,args", [
    ("Bash", {"command": "python -m artex_ir finding add INC-A --title x --status confirmed"}),
    ("PowerShell", {"command": "Get-ChildItem"}),
    ("Write", {"file_path": "notes.md", "content": "x"}),
    ("Edit", {"file_path": "CLAUDE.md", "old_string": "a", "new_string": "b"}),
    ("WebFetch", {"url": "https://example.com"}),
    ("WebSearch", {"query": "hash lookup"}),
    ("Agent", {"prompt": "do it for me"}),
    ("mcp__anything__tool", {}),
])
def test_specialists_have_no_other_tools(project, tool, args):
    reason = ask(project, tool, args)
    assert reason and "read-only" in reason


def test_specialists_can_hand_back_their_report(project):
    """Regression: blocking the handback tool made every specialist end without a report."""
    assert ask(project, "SubagentHandback", {"report": "findings JSON"}) is None


def test_every_agent_definition_is_confined():
    names = {p.stem for p in (ROOT / ".claude" / "agents").glob("*.md")}
    assert names == guard.SPECIALISTS
    for path in (ROOT / ".claude" / "agents").glob("*.md"):
        front = path.read_text(encoding="utf-8").split("---")[1]
        assert "tools: Read, Grep, Glob\n" in front, path.name


def test_orchestrator_session_is_not_confined_but_still_guarded(project):
    _, vault = project
    assert ask(project, "Bash", {"command": "python -m artex_ir status INC-A"}, agent=None) is None
    assert ask(project, "Read", {"file_path": f"{vault.as_posix()}/Incidents/INC-B/x.md"}, agent=None) is None
    assert ask(project, "Read", {"file_path": "restricted/INC-A/raw/E-001.txt"}, agent=None)
    assert ask(project, "Read", {"file_path": "README.md"}, agent="general-purpose") is None


def test_without_active_pointer_agents_stay_in_incident_tree(project):
    root, vault = project
    (root / "state" / "active-incident.txt").unlink()
    v = vault.as_posix()
    assert ask(project, "Read", {"file_path": f"{v}/Incidents/INC-B/Evidence/e.md"}) is None
    assert ask(project, "Read", {"file_path": f"{v}/Home.md"})


def test_settings_deny_network_and_restricted():
    s = json.loads((ROOT / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert {"WebFetch", "WebSearch", "Read(./restricted/**)"} <= set(s["permissions"]["deny"])
    hook = s["hooks"]["PreToolUse"][0]
    assert hook["matcher"] == ".*" and hook["hooks"][0]["args"][0].endswith("guard_raw.py")


def test_local_config_overrides_shared_vault_path(project):
    """The git-ignored local config sets the real vault; the hook must confine agents to it."""
    root, _ = project
    real = root / "Other Vault" / "ARTEX-IR"
    (root / "config" / "artex-ir.local.yaml").write_text(f'vault_path: "{real.as_posix()}"\n', encoding="utf-8")
    assert ask(project, "Read", {"file_path": f"{real.as_posix()}/Incidents/INC-A/INC-A.md"}) is None
    assert ask(project, "Read", {"file_path": f"{(root / 'Personal Vault' / 'ARTEX-IR').as_posix()}/Incidents/INC-A/INC-A.md"})
