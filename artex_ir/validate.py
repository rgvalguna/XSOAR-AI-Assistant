"""Evidence validation engine: deterministic checks that a record, a narrative, or a proposed
finding says nothing the evidence does not contain.

It catches invented indicators, commands, technique IDs and record ids, quotes that are not in
the evidence, and confirmed findings resting on reputation or agent state alone. It cannot
judge whether sound reasoning was applied to real evidence; that is the validator agent's job
and, finally, the analyst's.
"""
from __future__ import annotations

import re

from . import cmdref, iocs as ioc_mod, mitre, records
from .records import FINDING_STATUS, LEVELS, Incident
from .sanitize import TOKEN_RE
from .vault import ArtexError, Config, links_in, read_note

TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
COMMAND_RE = re.compile(r"(?<![\w!])!([A-Za-z][\w-]{2,})")
SHORT_ID_RE = re.compile(r"(?<![\w-])([EFCDAT])-(\d{3})\b")
VERDICT_RE = re.compile(r"\b(malicious|malware|compromised?|infected|clean|safe|benign|protected|"
                        r"not compromised|no compromise|contained)\b", re.I)
WEAK_KINDS = {"dbot", "xdr-endpoint"}
# A verdict taken from evidence that carries embedded instructions is the injection succeeding.
STEER_RE = re.compile(r"\b(false[- ]positive|benign|not malicious|harmless|safe to (close|ignore)|"
                      r"should be closed|can be closed|marked as|classif(y|ied) as|resolved|no (further )?action)\b", re.I)
ABOUT_INJECTION_RE = re.compile(r"\b(instruct|embedded|injection|attempt|tells|asks|addressed to|aimed at|"
                                r"lure|manipulat|planted)", re.I)
PREFIX = {"E": "evidence", "F": "finding", "C": "command", "D": "decision", "A": "assessment", "T": "task"}
STANDARD_FIELDS = ("classification", "attack_vector", "scope")


def _known(inc: Incident) -> dict:
    ev_text = ioc_mod.refang(records.evidence_text(inc)).lower()
    hub_text = read_note(inc.hub)[1].lower()
    known_iocs = {ioc_mod.refang(str(i["value"])).lower() for i in records.incident_iocs(inc)}
    ids = {kind: {m.get("id") for _, m, _ in inc.notes(kind)} for kind in PREFIX.values()}
    entity_dir = inc.dir / "Entities"
    tokens = {p.stem.replace(inc.id + "-", "", 1) for p in entity_dir.glob("*.md")} if entity_dir.exists() else set()
    techniques = {t for _, m, _ in inc.notes("finding") for t in links_in(m.get("techniques"))}
    reported = {t for _, m, _ in inc.notes("evidence") for t in m.get("reported_techniques", []) or []}
    return {"text": ev_text + "\n" + hub_text, "iocs": known_iocs, "ids": ids, "tokens": tokens,
            "techniques": techniques, "reported": reported}


def check_text(cfg: Config, inc: Incident, text: str, where: str, known: dict | None = None) -> tuple[list, list]:
    """Every indicator, command, technique, record id and entity token in `text` must exist in the record."""
    errors, warnings = [], []
    if not text or not text.strip():
        return errors, warnings
    known = known or _known(inc)
    for item in ioc_mod.extract(text)["iocs"]:
        value = item["value"].lower()
        if value not in known["iocs"] and value not in known["text"]:
            errors.append(f"{where}: {item['type']} indicator '{ioc_mod.defang(item['value'], item['type'])}' "
                          "does not appear in this incident's evidence")
    for tid in sorted(set(TECH_RE.findall(text))):
        if not mitre.validate([tid])[0]["valid"]:
            errors.append(f"{where}: {tid} is not a valid ATT&CK technique ID")
        elif tid not in known["techniques"]:
            note = "reported by the source product but not mapped to a finding" if tid in known["reported"] \
                else "not mapped to any finding"
            warnings.append(f"{where}: {tid} is {note}")
    for name in sorted(set(COMMAND_RE.findall(text))):
        if not cmdref.get(cfg, name):
            errors.append(f"{where}: command '!{name}' is not in the approved command reference")
    for prefix, num in set(SHORT_ID_RE.findall(text)):
        full = f"{inc.id}-{prefix}-{num}"
        if full not in known["ids"][PREFIX[prefix]]:
            errors.append(f"{where}: {prefix}-{num} does not exist in incident {inc.id}")
    for m in set(TOKEN_RE.findall(text)):
        token = f"{m[0]}-{m[1]}"
        if token not in known["tokens"]:
            errors.append(f"{where}: entity {token} does not exist in incident {inc.id}")
    return errors, warnings


def validate(cfg: Config, iid: str, narrative: str = "") -> dict:
    inc = Incident(cfg, iid)
    errors = [f"record: {p}" for p in records.lint(cfg, iid)["problems"]]
    warnings: list[str] = []
    known = _known(inc)
    kinds = {m.get("id"): m.get("kind") for _, m, _ in inc.notes("evidence")}

    for _, m, body in inc.notes("finding"):
        fid, cited = m.get("id"), links_in(m.get("evidence"))
        missing = records.missing_quotes(inc, m.get("evidence") or [], m.get("quotes") or [])
        if missing:
            errors.append(f"{fid}: {len(missing)} quote(s) no longer match the cited evidence")
        if m.get("status") == "confirmed":
            if not m.get("quotes"):
                warnings.append(f"{fid}: confirmed without a verbatim evidence quote")
            if cited and {kinds.get(e) for e in cited} <= WEAK_KINDS and VERDICT_RE.search(str(m.get("title", ""))):
                errors.append(f"{fid}: a verdict is marked confirmed on reputation or endpoint-state evidence "
                              "alone; that evidence shows a score or an agent state, not compromise or safety")
        e, w = check_text(cfg, inc, f"{m.get('title', '')}\n{body.split('## History')[0]}", fid, known)
        errors += e
        warnings += w

    assessments = inc.notes("assessment")
    if assessments:
        _, am, ab = assessments[-1]
        e, w = check_text(cfg, inc, ab + f"\n{am.get('attack_vector', '')}\n{am.get('scope', '')}", am.get("id"), known)
        errors += e
        warnings += w
        if am.get("severity") not in (None, "unknown") and not am.get("basis"):
            warnings.append(f"{am.get('id')}: severity is set without a scoring basis. Alert severity from the "
                            "product is not incident severity; score it with the risk command")
        for field in STANDARD_FIELDS:
            if not am.get(field):
                warnings.append(f"{am.get('id')}: '{field}' is not set; reports will show it as Unknown")
        if am.get("disposition") in ("false-positive", "benign-true-positive") and not any(
                m.get("kind") == "disposition" for _, m, _ in inc.notes("decision")):
            errors.append(f"{am.get('id')}: disposition '{am.get('disposition')}' has no analyst disposition decision")
    else:
        warnings.append("no assessment recorded yet")

    if narrative.strip():
        e, w = check_text(cfg, inc, narrative, "narrative", known)
        errors += e
        warnings += w
    return {"incident": iid, "ok": not errors, "errors": errors, "warnings": warnings,
            "limits": "Checks that referenced facts exist in the record. It does not judge the reasoning."}


def check_proposal(cfg: Config, iid: str, proposal: dict) -> list[str]:
    """Validate one proposed finding (from any engine) before it may be written. Returns errors."""
    inc = Incident(cfg, iid)
    errors = []
    title = str(proposal.get("title") or "").strip()
    status = proposal.get("status")
    if not 8 <= len(title) <= 300:
        errors.append("title must be 8-300 characters")
    if status not in FINDING_STATUS:
        errors.append(f"status '{status}' is not one of {', '.join(FINDING_STATUS)}")
    if proposal.get("confidence", "medium") not in LEVELS:
        errors.append("confidence must be low, medium or high")
    cited = []
    for e in proposal.get("evidence") or []:
        try:
            cited.append(inc.resolve("evidence", str(e)).stem)
        except ArtexError as exc:
            errors.append(str(exc))
    if status == "confirmed" and not cited:
        errors.append("a confirmed finding must cite evidence")
    quotes = [str(q) for q in proposal.get("quotes") or [] if str(q).strip()]
    if status in ("confirmed", "suspected") and not quotes:
        errors.append("confirmed and suspected findings need at least one verbatim quote from the evidence")
    if quotes and not errors:
        if records.missing_quotes(inc, [f"[[{c}]]" for c in cited], quotes):
            errors.append("a quote does not appear verbatim in the cited evidence")
    for tid in proposal.get("techniques") or []:
        if not mitre.validate([str(tid)])[0]["valid"]:
            errors.append(f"{tid} is not a valid ATT&CK technique ID")
    flagged = {m.get("id") for _, m, _ in inc.notes("evidence") if m.get("injection_flags")}
    if cited and set(cited) <= flagged and STEER_RE.search(title) and not ABOUT_INJECTION_RE.search(title):
        errors.append("the cited evidence contains embedded instructions, and this finding repeats their "
                      "verdict as fact. Record that the evidence contains such instructions instead")
    kinds = {m.get("id"): m.get("kind") for _, m, _ in inc.notes("evidence")}
    if status == "confirmed" and cited and {kinds.get(c) for c in cited} <= WEAK_KINDS and VERDICT_RE.search(title):
        errors.append("verdict confirmed on reputation or endpoint-state evidence alone")
    e, _ = check_text(cfg, inc, f"{title}\n{proposal.get('body') or ''}", "proposal")
    return errors + e
