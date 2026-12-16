"""Vault scaffold: .obsidian config, Home, dashboards (Bases), KB seed, Obsidian templates.

Existing files are never overwritten, so your edits and verified flags survive re-running init-vault.
"""
from __future__ import annotations

import json

import yaml

from . import cmdref
from .risk import DEFAULT_MATRIX
from .vault import Config, write_note, write_text

CORE_PLUGINS = {
    "file-explorer": True, "global-search": True, "switcher": True, "graph": True, "backlink": True,
    "canvas": True, "outgoing-link": True, "tag-pane": True, "properties": True, "page-preview": True,
    "templates": True, "command-palette": True, "editor-status": True, "bookmarks": True,
    "outline": True, "word-count": True, "file-recovery": True, "bases": True,
    "sync": False, "publish": False, "daily-notes": False,
}


def _rgb(hex_color: str) -> dict:
    return {"a": 1, "rgb": int(hex_color, 16)}


GRAPH = {
    "colorGroups": [
        {"query": "tag:#ir/incident", "color": _rgb("e03131")},
        {"query": "tag:#ir/status/confirmed", "color": _rgb("f08c00")},
        {"query": "tag:#ir/status/suspected", "color": _rgb("fcc419")},
        {"query": "tag:#ir/finding", "color": _rgb("adb5bd")},
        {"query": "tag:#ir/evidence", "color": _rgb("2f9e44")},
        {"query": "tag:#ir/ioc", "color": _rgb("9c36b5")},
        {"query": "tag:#ir/technique", "color": _rgb("1c7ed6")},
        {"query": "tag:#ir/entity", "color": _rgb("0c8599")},
        {"query": "tag:#ir/command", "color": _rgb("868e96")},
    ],
    "showTags": False, "showAttachments": False, "showOrphans": True,
}


def _base(filters: list, views: list, properties: dict | None = None, formulas: dict | None = None,
          folder: str = "") -> str:
    if folder:      # ARTEX-IR lives in a subfolder of a larger vault: ignore notes elsewhere
        filters = [f'file.inFolder("{folder}")'] + filters
    doc: dict = {"filters": {"and": filters}}
    if formulas:
        doc["formulas"] = formulas
    if properties:
        doc["properties"] = {k: {"displayName": v} for k, v in properties.items()}
    doc["views"] = views
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=10000)


def _view(name: str, order: list[str], filters: list | None = None, group: str | None = None) -> dict:
    v: dict = {"type": "table", "name": name}
    if filters:
        v["filters"] = {"and": filters}
    if group:
        v["groupBy"] = {"property": group, "direction": "ASC"}
    v["order"] = order
    return v


def bases(folder: str = "") -> dict[str, str]:
    inc_cols = ["file.name", "title", "status", "severity", "confidence", "updated"]
    find_cols = ["file.name", "title", "status", "confidence", "incident", "evidence", "techniques"]
    ioc_cols = ["value", "ioc_type", "formula.incident_count", "dbot_label", "dbot_conflict", "incidents",
                "last_seen"]
    cmd_cols = ["file.name", "purpose", "state_changing", "verified", "verified_pack_version", "doc_check"]
    ev_cols = ["file.name", "kind", "incident", "source_command", "injection_flags", "collected"]
    run_cols = ["file.name", "command", "state", "state_changing", "incident", "output"]
    task_cols = ["file.name", "agent", "state", "engine", "incident", "proposals_accepted",
                 "proposals_rejected", "created"]
    def _b(*args, **kwargs):
        return _base(*args, folder=folder, **kwargs)

    return {
        "Incidents.base": _b(['type == "incident"'], [
            _view("Open", inc_cols, ['status != "closed"']),
            _view("All", inc_cols, group="note.status")]),
        "Findings.base": _b(['type == "finding"'], [
            _view("By status", find_cols, group="note.status"),
            _view("Open gaps", find_cols, [{"or": ['status == "missing"', 'status == "unknown"']},
                                           "accepted != true"]),
            _view("Assumptions", find_cols, ['status == "assumption"'])]),
        "IOCs.base": _b(['type == "ioc"'], [
            _view("All", ioc_cols, group="note.ioc_type"),
            _view("Seen in several incidents", ioc_cols, ["formula.incident_count > 1"]),
            _view("Scored suspicious or bad", ioc_cols, ["dbot_score >= 2"])],
            properties={"formula.incident_count": "Incidents", "ioc_type": "Type", "dbot_label": "DBot"},
            formulas={"incident_count": "incidents.length"}),
        "Commands.base": _b(['type == "command-ref"'], [
            _view("All", cmd_cols),
            _view("Unverified", cmd_cols, ["verified != true"]),
            _view("State-changing", cmd_cols, ["state_changing == true"])]),
        "Evidence.base": _b(['type == "evidence"'], [
            _view("All", ev_cols, group="note.incident"),
            _view("Injection flags", ev_cols, ["injection_flags > 0"])]),
        "Agent activity.base": _b(['type == "task"'], [
            _view("Recent", task_cols, group="note.incident"),
            _view("Running", task_cols, ['state == "running"']),
            _view("By agent", task_cols, group="note.agent")]),
        "Command runs.base": _b(['type == "command-run"'], [
            _view("Pending", run_cols, [{"or": ['state == "recommended"', 'state == "needs-approval"',
                                                'state == "approved"']}]),
            _view("All", run_cols, group="note.state")]),
    }


HOME = """# ARTEX-IR

Incident response workspace. Notes here are sanitized: real hostnames, users and internal addresses are replaced by tokens such as `HOST-001`. Keep this vault out of Obsidian Sync and cloud-synced folders.

## Open incidents

![[Incidents.base#Open]]

## Agent activity

![[Agent activity.base#Recent]]

## Pending commands

![[Command runs.base#Pending]]

## Open evidence gaps

![[Findings.base#Open gaps]]

## IOCs seen in several incidents

![[IOCs.base#Seen in several incidents]]

## Reference

- [[Severity Matrix]]
- Command reference: ![[Commands.base#Unverified]]
"""

MATRIX_NOTE = """# Severity Matrix

`/risk` reads the YAML block below. Edit weights, level wording and band thresholds to match your organization's criteria. Keep it a single valid YAML block.

```yaml
{matrix}```
"""

PLAYBOOK_README = """# Playbooks

Put your own investigation procedures here, one note per scenario (phishing, malware execution, credential misuse ...). Skills consult these notes when choosing the next step. Write them in sanitized, generic terms.
"""

TI_README = """# Approved threat intelligence

Put intelligence your organization has approved for this tool here, one note per source or report. The threat-intelligence agent reads only this folder and the IOC notes from earlier incidents. It has no network access and performs no external lookups.

For each note, record the source, its reliability rating, the date, and the handling marking. Do not store restricted intelligence here: everything in this vault can be read by the AI engines.
"""

ANALYST_NOTE_TEMPLATE = """---
type: analyst-note
incident:
tags:
  - ir/analyst-note
---

# {{title}}

Date: {{date}} {{time}}

## Observation

## Why it matters

## Follow-up
"""


def init_vault(cfg: Config) -> dict:
    v = cfg.vault
    created = []

    def put(path, text):
        if not path.exists():
            write_text(path, text)
            created.append(path.relative_to(v).as_posix())

    for d in ("Incidents", "IOCs", "KB/Commands", "KB/MITRE", "KB/Playbooks", "KB/Threat Intel",
              "Dashboards", "Templates"):
        (v / d).mkdir(parents=True, exist_ok=True)
    nested = cfg.obsidian_root != v      # inside someone's existing vault: leave its settings alone
    if not nested:
        put(v / ".obsidian" / "core-plugins.json", json.dumps(CORE_PLUGINS, indent=2))
        put(v / ".obsidian" / "community-plugins.json", "[]")
        put(v / ".obsidian" / "graph.json", json.dumps(GRAPH, indent=2))
        put(v / ".obsidian" / "templates.json", json.dumps({"folder": "Templates"}, indent=2))
        put(v / ".obsidian" / "app.json", json.dumps({"alwaysUpdateLinks": True, "newFileLocation": "current"}, indent=2))
    put(v / "Home.md", HOME)
    for name, text in bases(cfg.vault_folder).items():
        put(v / "Dashboards" / name, text)
    if not (v / "KB" / "Severity Matrix.md").exists():
        write_note(v / "KB" / "Severity Matrix.md", {"type": "kb", "tags": ["ir/kb"]},
                   MATRIX_NOTE.format(matrix=DEFAULT_MATRIX))
        created.append("KB/Severity Matrix.md")
    put(v / "KB" / "Playbooks" / "README.md", PLAYBOOK_README)
    put(v / "KB" / "Threat Intel" / "About approved intelligence.md", TI_README)
    put(v / "Templates" / "Analyst note.md", ANALYST_NOTE_TEMPLATE)
    (cfg.restricted / "inbox").mkdir(parents=True, exist_ok=True)
    put_readme = cfg.restricted / "README.txt"
    if not put_readme.exists():
        write_text(put_readme, "Raw evidence, pseudonym mappings and re-identified reports.\n"
                               "Claude Code is denied access to this folder. Do not move it into the vault.\n"
                               "Drop files to ingest into inbox/ and run: python -m artex_ir ingest <ID> --inbox <file>\n")
    seeded = cmdref.seed(cfg)
    return {"vault": str(v), "obsidian_vault": str(cfg.obsidian_root), "nested": nested,
            "created": created, "commands_seeded": seeded}
