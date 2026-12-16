#!/usr/bin/env python3
"""PreToolUse guard for ARTEX-IR.

1. Keeps unsanitized data out of the conversation, for every session and agent:
   - file tools aimed at the restricted folder (raw evidence, pseudonym mapping, re-identified reports)
   - shell commands that mention the restricted folder or read the clipboard directly
2. Confines the specialist agents (ir-triage, ir-malware, ...): they may only use Read, Grep and
   Glob, and only inside the active incident's folder, the shared IOC notes and the knowledge
   base. This enforces "read-only analysis" and isolation between incidents in code, in addition
   to each agent's own tool list.

Evidence must enter through `python -m artex_ir ingest`, which sanitizes locally.
This is defence in depth alongside permissions.deny. It is not a sandbox: it matches paths and
command text, so it cannot catch every indirect route.

Exit code 2 blocks the call and shows stderr to Claude. Standard library only.
"""
import json
import os
import re
import sys

FILE_TOOLS = {"Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "Grep", "Glob"}
READ_TOOLS = {"Read", "Grep", "Glob"}
# Harness tools a subagent needs to finish: returning its report is not an action on anything.
HANDBACK_TOOLS = {"SubagentHandback", "StructuredOutput"}
SHELL_TOOLS = {"Bash", "PowerShell"}
SPECIALISTS = {"ir-triage", "ir-xdr-endpoint", "ir-malware", "ir-forensics", "ir-threat-intel",
               "ir-command-advisor", "ir-mitre", "ir-risk", "ir-evidence-validator", "ir-report-writer"}
CLIPBOARD = re.compile(r"get-clipboard|\bgcb\b|\bpbpaste\b|\bxclip\b|\bxsel\b|wl-paste|pyperclip|"
                       r"clipboard_get|win32clipboard|Windows\.Forms\.Clipboard|GetClipboard", re.I)
ARTEX_CLI = re.compile(r"-m\s+artex_ir\b")
REASON = ("Blocked by ARTEX-IR: {what}. Raw evidence, the pseudonym mapping and re-identified reports "
          "must not enter the conversation. Use `python -m artex_ir ingest <ID> --clipboard|--inbox <file>` "
          "and read the sanitized note in the vault instead.")
AGENT_REASON = ("Blocked by ARTEX-IR: {what}. Specialist agents are read-only and limited to the active "
                "incident's folder, the IOC notes and the knowledge base. Report what you need to the "
                "orchestrator instead.")


def norm(path: str) -> str:
    path = path.strip().strip("\"'").replace("\\", "/")
    m = re.match(r"^/([a-zA-Z])/(.*)$", path)          # Git Bash /d/x -> d:/x
    if m:
        path = f"{m.group(1)}:/{m.group(2)}"
    return os.path.normcase(os.path.normpath(path)).replace("\\", "/")


def setting(project: str, key: str, default: str) -> str:
    # The git-ignored local config overrides the shared one, as in artex_ir.vault.Config.load.
    for name in ("artex-ir.local.yaml", "artex-ir.yaml"):
        try:
            with open(os.path.join(project, "config", name), encoding="utf-8") as fh:
                m = re.search(rf"(?m)^{key}:\s*(?:\"([^\"]*)\"|'([^']*)'|([^#\r\n]+))", fh.read())
                if m:
                    return (m.group(1) or m.group(2) or m.group(3)).strip()
        except OSError:
            pass
    return default


def project_path(project: str, value: str) -> str:
    return norm(value if os.path.isabs(value) or re.match(r"^[a-zA-Z]:", value) else os.path.join(project, value))


def restricted_dirs(project: str) -> list[str]:
    return [project_path(project, setting(project, "restricted_path", "restricted"))]


def resolve(path: str, cwd: str) -> str:
    return norm(path if os.path.isabs(path) or re.match(r"^(/[a-zA-Z]/|[a-zA-Z]:)", path) else os.path.join(cwd, path))


def inside(path: str, roots: list[str], cwd: str) -> bool:
    if not path:
        return False
    full = resolve(path, cwd)
    return any(full == r or full.startswith(r + "/") for r in roots)


def agent_roots(project: str) -> list[str]:
    vault = project_path(project, setting(project, "vault_path", "vault"))
    active = ""
    try:
        with open(os.path.join(project, "state", "active-incident.txt"), encoding="utf-8") as fh:
            active = fh.read().strip()
    except OSError:
        pass
    incidents = f"{vault}/incidents/{active.lower()}" if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", active) \
        else f"{vault}/incidents"
    return [norm(incidents), norm(f"{vault}/IOCs"), norm(f"{vault}/KB")]


def decide_agent(event: dict, project: str) -> str | None:
    tool = event.get("tool_name", "")
    args = event.get("tool_input") or {}
    cwd = event.get("cwd") or project
    if tool in HANDBACK_TOOLS:
        return None
    if tool not in READ_TOOLS:
        return AGENT_REASON.format(what=f"the {tool} tool is not available to specialist agents")
    target = str(args.get("file_path") or args.get("path") or "")
    if not target:
        return AGENT_REASON.format(what=f"{tool} needs an explicit path inside the incident folder")
    if not inside(target, agent_roots(project), cwd):
        return AGENT_REASON.format(what="that path is outside the active incident")
    pattern = str(args.get("pattern") or "") if tool == "Glob" else str(args.get("glob") or "")
    if ".." in pattern.replace("\\", "/").split("/"):
        return AGENT_REASON.format(what="the pattern leaves the incident folder")
    return None


def decide(event: dict, project: str) -> str | None:
    """Return a reason to block, or None to allow."""
    tool = event.get("tool_name", "")
    args = event.get("tool_input") or {}
    cwd = event.get("cwd") or project
    roots = restricted_dirs(project)
    leaf = roots[0].rsplit("/", 1)[-1]

    if event.get("agent_type") in SPECIALISTS:
        reason = decide_agent(event, project)
        if reason:
            return reason

    if tool in FILE_TOOLS:
        for key in ("file_path", "path", "notebook_path"):
            if inside(str(args.get(key) or ""), roots, cwd):
                return REASON.format(what=f"{tool} targets the restricted folder")
        for key in ("pattern", "glob"):
            value = norm(str(args.get(key) or "")) if tool == "Glob" or key == "glob" else ""
            if value and (f"{leaf}/" in value + "/" or any(r in value for r in roots)):
                return REASON.format(what=f"{tool} pattern targets the restricted folder")
        return None

    if tool in SHELL_TOOLS:
        command = str(args.get("command") or "")
        flat = command.replace("\\", "/").lower()
        if re.search(rf"(^|[^a-z0-9_]){re.escape(leaf)}(/|\b)", flat) or any(r in norm(flat) for r in roots):
            return REASON.format(what="the command references the restricted folder")
        if "mapping.json" in flat:
            return REASON.format(what="the command references the pseudonym mapping")
        if CLIPBOARD.search(command) and not ARTEX_CLI.search(command):
            return REASON.format(what="the command reads the clipboard directly")
    return None


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    project = os.environ.get("CLAUDE_PROJECT_DIR") or os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    reason = decide(event, project)
    if reason:
        print(reason, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
