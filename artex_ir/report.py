"""Report generation: Markdown note in the vault, plus TXT / JSON / DOCX / PDF exports."""
from __future__ import annotations

import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from . import audit, mitre, records, timeline as tl, validate as validator
from .sanitize import reidentify
from .vault import Config, ArtexError, links_in, now, obsidian_uri, read_note, write_note, write_text

TEMPLATES = Path(__file__).resolve().parent.parent / "templates" / "reports"
TYPES = {"rapid": "Rapid Incident Assessment", "technical": "Detailed Technical Incident Report",
         "warroom": "War Room Entry", "executive": "Executive Incident Summary",
         "leadership": "Leadership Briefing", "closure": "Incident Closure Report",
         "spot": "Spot Report", "assessment": "Standard Incident Assessment"}
FORMATS = ("md", "txt", "json", "docx", "pdf")
WIKILINK = re.compile(r"!?\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|([^\]]*))?\]\]")


def _description(body: str) -> str:
    text = re.sub(r"^# .*\n", "", body, count=1)
    return text.split("## History")[0].strip()


SPOT_FIELDS = ("what", "where", "when", "who", "why", "how", "action_taken", "current_status",
               "recommendations")


def _sections(body: str) -> dict:
    """Split an assessment note body into its '## Heading' sections."""
    out, key = {}, None
    for line in body.splitlines():
        if line.startswith("## "):
            key = line[3:].strip().lower().replace(" ", "_")
            out[key] = []
        elif key:
            out[key].append(line)
    return {k: "\n".join(v).strip() for k, v in out.items()}


def context(cfg: Config, iid: str, narrative: str = "", spot: dict | None = None) -> dict:
    inc = records.Incident(cfg, iid)
    st = records.status(cfg, iid)
    findings = []
    for _, m, b in inc.notes("finding"):
        findings.append({"id": m["id"], "title": m.get("title", ""), "status": m.get("status"),
                         "confidence": m.get("confidence"), "accepted": m.get("accepted", False),
                         "evidence": links_in(m.get("evidence")), "techniques": links_in(m.get("techniques")),
                         "description": _description(b)})
    tech_ids = sorted({t for f in findings for t in f["techniques"]})
    techniques = []
    if tech_ids:
        for res in mitre.validate(tech_ids):
            if res["valid"]:
                name = f"{res['parent']}: {res['name']}" if res["parent"] else res["name"]
                techniques.append({"id": res["id"], "name": name, "tactics": res["tactics"],
                                   "findings": [f["id"] for f in findings if res["id"] in f["techniques"]]})
    events = records.load_events(inc)
    for e in events:
        e["source_text"] = WIKILINK.sub(lambda m: m.group(1), e.get("source", "")).strip("` ")
    assessments = [{"id": m["id"], "revision": m.get("revision"), "severity": m.get("severity"),
                    "confidence": m.get("confidence"), "created": m.get("created")}
                   for _, m, _ in inc.notes("assessment")]
    summary = ""
    if st["latest_assessment"]:
        summary = re.sub(r"^# .*\n", "", st["latest_assessment"]["text"], count=1)
        summary = re.sub(r"^## Summary\s*\n", "", summary.strip(), count=1)
        summary = re.sub(r"(?m)^#{2,6}\s+(.*)$", r"**\1**", summary).strip()   # demote inner headings
    return {
        "generated": now(), "incident": st["incident"], "id": iid,
        "narrative": narrative.strip(), "assessment_text": summary, "assessments": assessments,
        "findings": findings,
        "by_status": {s: [f for f in findings if f["status"] == s] for s in records.FINDING_STATUS},
        "evidence": st["evidence"], "commands": st["commands"], "decisions": st["decisions"],
        "iocs": records.incident_iocs(inc), "techniques": techniques,
        "events": events, "gaps": tl.gaps(events), "closure": records.closure_check(cfg, iid),
        "platform": cfg.settings.get("platform", ""),
        **_standard(st, findings, events, spot or {}),
    }


def _standard(st: dict, findings: list, events: list, spot: dict) -> dict:
    """Fields of the standard assessment and the spot report. Missing values are never guessed."""
    hub, latest = st["incident"], st["latest_assessment"] or {}
    pending_word = "Unknown" if hub.get("status") == "closed" else "Under Investigation"
    sections = _sections(latest.get("text", ""))
    outcomes: dict = {}
    for e in st["evidence"]:
        for k, v in (e.get("alert_outcomes") or {}).items():
            outcomes[k] = outcomes.get(k, 0) + v
    hosts, users = st["affected"]["hosts"], st["affected"]["users"]
    vector = latest.get("attack_vector") or ""
    scope = latest.get("scope") or ""
    pending = [c for c in st["commands"] if c["state"] in ("recommended", "needs-approval", "approved")]
    done = [c for c in st["commands"] if c["state"] == "run"]
    confirmed = [f for f in findings if f["status"] == "confirmed"]
    derived = {
        "what": hub.get("title") or pending_word,
        "where": ", ".join(hosts) or pending_word,
        "when": (f"{events[0]['time']} to {events[-1]['time']} (UTC, observed events)" if events else pending_word),
        "who": (f"Affected account(s): {', '.join(users)}. Actor: {pending_word}" if users else pending_word),
        "why": pending_word,
        "how": (f"{vector} ({latest.get('attack_vector_status')})" if vector else pending_word),
        "action_taken": "; ".join([c["command_line"] for c in done] + [f"{d['kind']} ({d['id']})" for d in st["decisions"]])
                        or "None recorded",
        "current_status": f"{hub.get('status')}; severity {hub.get('severity')}; "
                          f"disposition {latest.get('disposition') or 'under-investigation'}",
        "recommendations": sections.get("recommended_actions") or pending_word,
    }
    unknown_keys = [k for k in spot if k not in SPOT_FIELDS]
    if unknown_keys:
        raise ArtexError(f"Unknown spot report field(s): {', '.join(unknown_keys)}. Valid: {', '.join(SPOT_FIELDS)}")
    return {
        "classification": latest.get("classification") or hub.get("classification") or pending_word,
        "disposition": latest.get("disposition") or "under-investigation",
        "attack_vector": vector or pending_word, "attack_vector_status": latest.get("attack_vector_status") or "unknown",
        "scope": scope or pending_word, "scope_status": latest.get("scope_status") or "unknown",
        "affected_hosts": hosts, "affected_users": users, "outcomes": outcomes,
        "summary": sections.get("summary", ""), "impact": sections.get("impact") or pending_word,
        "basis": sections.get("scoring_basis", ""), "actions": sections.get("recommended_actions") or pending_word,
        "pending": pending, "engine": latest.get("engine") or "",
        "open_gaps": [f for f in findings if f["status"] in ("missing", "unknown") and not f["accepted"]],
        "confirmed": confirmed, "pending_word": pending_word,
        "spot": {k: (str(spot.get(k)).strip() or derived[k]) if spot.get(k) else derived[k] for k in SPOT_FIELDS},
    }


def render_markdown(cfg: Config, iid: str, rtype: str, narrative: str = "",
                    spot: dict | None = None) -> tuple[str, dict]:
    if rtype not in TYPES:
        raise ArtexError(f"Report type must be one of: {', '.join(TYPES)}")
    env = Environment(loader=FileSystemLoader(str(TEMPLATES)), undefined=StrictUndefined,
                      trim_blocks=True, lstrip_blocks=True, keep_trailing_newline=True)
    env.filters["cell"] = lambda v: str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")
    ctx = context(cfg, iid, narrative, spot)
    ctx["report_title"] = TYPES[rtype]
    text = env.get_template(f"{rtype}.md.j2").render(**ctx)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n", ctx


# ------------------------------------------------------- mini Markdown model
def plain(text: str) -> str:
    text = WIKILINK.sub(lambda m: m.group(2) or m.group(1), text)
    text = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", text)
    return text.replace("\\|", "|")


def blocks(md: str) -> list[tuple]:
    """Parse the subset of Markdown the templates emit."""
    out, lines, i = [], plain(md).splitlines(), 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
        elif line.startswith("```"):
            j = i + 1
            while j < len(lines) and not lines[j].startswith("```"):
                j += 1
            out.append(("code", "\n".join(lines[i + 1:j])))
            i = j + 1
        elif m := re.match(r"^(#{1,6})\s+(.*)$", line):
            out.append(("h", len(m.group(1)), m.group(2).strip()))
            i += 1
        elif line.lstrip().startswith("|") and i + 1 < len(lines) and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]):
            split = lambda l: [c.strip() for c in re.split(r"(?<!\\)\|", l.strip().strip("|"))]
            header, rows, j = split(line), [], i + 2
            while j < len(lines) and lines[j].lstrip().startswith("|"):
                rows.append(split(lines[j]))
                j += 1
            out.append(("table", header, rows))
            i = j
        elif re.match(r"^\s*[-*]\s+", line):
            items = []
            while i < len(lines) and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*]\s+", "", lines[i]))
                i += 1
            out.append(("ul", items))
        elif line.startswith(">"):
            quote = []
            while i < len(lines) and lines[i].startswith(">"):
                quote.append(re.sub(r"^>\s?(\[![a-z]+\]\s*)?", "", lines[i]))
                i += 1
            out.append(("p", " ".join(q for q in quote if q)))
        else:
            para = [line.strip()]
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#{1,6}\s|\s*[-*]\s|\||>|```)", lines[i]):
                para.append(lines[i].strip())
                i += 1
            out.append(("p", " ".join(para)))
    return out


def segments(text: str) -> list[tuple[str, bool]]:
    """Split inline text into (text, bold) runs; drop code ticks and emphasis marks."""
    text = text.replace("`", "")
    parts = re.split(r"\*\*(.+?)\*\*", text)
    return [(p, i % 2 == 1) for i, p in enumerate(parts) if p]


def to_txt(md: str) -> str:
    out = []
    for b in blocks(md):
        if b[0] == "h":
            title = b[2].upper() if b[1] <= 2 else b[2]
            out += ["", title, ("=" if b[1] == 1 else "-") * len(title)]
        elif b[0] == "p":
            out += ["".join(s for s, _ in segments(b[1])), ""]
        elif b[0] == "ul":
            out += ["  - " + "".join(s for s, _ in segments(i)) for i in b[1]] + [""]
        elif b[0] == "code":
            out += ["    " + l for l in b[1].splitlines()] + [""]
        elif b[0] == "table":
            rows = [b[1]] + b[2]
            rows = [["".join(s for s, _ in segments(c)) for c in r] for r in rows]
            widths = [min(48, max(len(r[k]) if k < len(r) else 0 for r in rows)) for k in range(len(b[1]))]
            for n, r in enumerate(rows):
                out.append("  ".join((r[k] if k < len(r) else "").ljust(widths[k]) for k in range(len(widths))).rstrip())
                if n == 0:
                    out.append("  ".join("-" * w for w in widths))
            out.append("")
    return re.sub(r"\n{3,}", "\n\n", "\n".join(out)).strip() + "\n"


def to_docx(md: str, path: Path) -> None:
    try:
        import docx
    except ImportError:
        raise ArtexError("DOCX export needs python-docx: pip install python-docx") from None
    doc = docx.Document()

    def runs(par, text):
        for seg, bold in segments(text):
            par.add_run(seg).bold = bold

    for b in blocks(md):
        if b[0] == "h":
            doc.add_heading("".join(s for s, _ in segments(b[2])), level=min(b[1], 4) if b[1] > 1 else 0)
        elif b[0] == "p":
            runs(doc.add_paragraph(), b[1])
        elif b[0] == "ul":
            for item in b[1]:
                runs(doc.add_paragraph(style="List Bullet"), item)
        elif b[0] == "code":
            par = doc.add_paragraph()
            par.add_run(b[1]).font.name = "Consolas"
        elif b[0] == "table":
            table = doc.add_table(rows=1, cols=len(b[1]))
            table.style = "Light Grid Accent 1"
            for k, h in enumerate(b[1]):
                table.rows[0].cells[k].text = ""
                table.rows[0].cells[k].paragraphs[0].add_run(h.replace("`", "")).bold = True
            for row in b[2]:
                cells = table.add_row().cells
                for k in range(len(b[1])):
                    cells[k].text = ""
                    runs(cells[k].paragraphs[0], row[k] if k < len(row) else "")
            doc.add_paragraph()
    path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(path))


def to_pdf(md: str, path: Path) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.platypus import ListFlowable, ListItem, Paragraph, Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        raise ArtexError("PDF export needs reportlab: pip install reportlab") from None

    font, bold = "Helvetica", "Helvetica-Bold"
    for regular, strong in (("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
                            ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
                             "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf")):
        if Path(regular).exists() and Path(strong).exists():
            try:
                pdfmetrics.registerFont(TTFont("ArtexSans", regular))
                pdfmetrics.registerFont(TTFont("ArtexSans-Bold", strong))
                font, bold = "ArtexSans", "ArtexSans-Bold"
                break
            except Exception:
                pass

    def clean(text: str) -> str:
        if font == "Helvetica":
            text = text.replace("→", "->").replace("…", "...").encode("latin-1", "replace").decode("latin-1")
        return text

    def rich(text: str) -> str:
        return "".join(f'<font name="{bold}">{escape(clean(s))}</font>' if b else escape(clean(s))
                       for s, b in segments(text))

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontName=font, fontSize=9.5, leading=13)
    cell = ParagraphStyle("cell", parent=body, fontSize=8, leading=10)
    head = {n: ParagraphStyle(f"h{n}", parent=body, fontName=bold, fontSize=s, leading=s + 4,
                              spaceBefore=10 if n > 1 else 0, spaceAfter=5)
            for n, s in ((1, 17), (2, 13), (3, 11), (4, 10))}
    code = ParagraphStyle("code", parent=base["Code"], fontSize=7.5, leading=9.5)
    doc = SimpleDocTemplate(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm)
    width = A4[0] - 36 * mm
    story = []
    for b in blocks(md):
        if b[0] == "h":
            story.append(Paragraph(rich(b[2]), head[min(b[1], 4)]))
        elif b[0] == "p":
            story += [Paragraph(rich(b[1]), body), Spacer(1, 4)]
        elif b[0] == "ul":
            story += [ListFlowable([ListItem(Paragraph(rich(i), body), leftIndent=12) for i in b[1]],
                                   bulletType="bullet", start="•", leftIndent=12), Spacer(1, 4)]
        elif b[0] == "code":
            wrapped = "\n".join(l[k:k + 110] for l in b[1].splitlines() for k in range(0, max(len(l), 1), 110))
            story += [Preformatted(clean(wrapped), code), Spacer(1, 4)]
        elif b[0] == "table":
            n = len(b[1])
            data = [[Paragraph(f'<font name="{bold}">{escape(clean(h.replace("`", "")))}</font>', cell) for h in b[1]]]
            data += [[Paragraph(rich(r[k] if k < len(r) else ""), cell) for k in range(n)] for r in b[2]]
            t = Table(data, colWidths=[width / n] * n, repeatRows=1)
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                                   ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e9ecef")),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story += [t, Spacer(1, 8)]
    path.parent.mkdir(parents=True, exist_ok=True)
    doc.build(story)


# ------------------------------------------------------------------ driver
def generate(cfg: Config, iid: str, rtype: str, formats: list[str], narrative: str = "",
             reidentified: bool = False, spot: dict | None = None, allow_unvalidated: bool = False) -> dict:
    bad = [f for f in formats if f not in FORMATS]
    if bad:
        raise ArtexError(f"Unknown format(s): {', '.join(bad)}. Choose from: {', '.join(FORMATS)}")
    inc = records.Incident(cfg, iid)
    check = validator.validate(cfg, iid, narrative + "\n" + "\n".join(str(v) for v in (spot or {}).values()))
    if not check["ok"] and not allow_unvalidated:
        shown = "; ".join(check["errors"][:5])
        raise ArtexError(f"Report not generated: validation found {len(check['errors'])} error(s): {shown}. "
                         "Fix the record or the narrative (see: validate <ID>).")
    audit.log(cfg, iid, "report.generate", records.ENGINE, type=rtype, formats=formats,
              reidentified=reidentified, validation_errors=len(check["errors"]))
    md, ctx = render_markdown(cfg, iid, rtype, narrative, spot)
    stamp = now().replace(":", "").replace("-", "")[:13]
    base = f"{iid} {TYPES[rtype]} {stamp}"
    written = []

    if reidentified:
        mapping = inc.mapping()
        md = reidentify(md, mapping)
        ctx = json.loads(reidentify(json.dumps(ctx, default=str), mapping))
        out_dir = inc.rdir / "reports"
        md_path = out_dir / f"{base}.md"
    else:
        out_dir = inc.dir / "Reports" / "Exports"
        md_path = inc.dir / "Reports" / f"{base}.md"

    for fmt in formats:
        if fmt == "md":
            if reidentified:
                write_text(md_path, md)
            else:
                write_note(md_path, {"type": "report", "report_type": rtype, "incident": f"[[{iid}]]",
                                     "generated": ctx["generated"], "tags": ["ir/report", f"ir/report/{rtype}"]}, md)
            written.append(md_path)
        elif fmt == "txt":
            written.append(write_text(out_dir / f"{base}.txt", to_txt(md)))
        elif fmt == "json":
            written.append(write_text(out_dir / f"{base}.json", json.dumps(ctx, indent=2, default=str)))
        elif fmt == "docx":
            to_docx(md, out_dir / f"{base}.docx")
            written.append(out_dir / f"{base}.docx")
        elif fmt == "pdf":
            to_pdf(md, out_dir / f"{base}.pdf")
            written.append(out_dir / f"{base}.pdf")
    if reidentified:
        return {"report": TYPES[rtype], "reidentified": True, "files_written": len(written),
                "location": f"restricted/{iid}/reports/",
                "note": "Contains real identifiers. Open it yourself; Claude does not read this folder."}
    inc.touch()
    return {"report": TYPES[rtype], "validation_warnings": check["warnings"][:10],
            "validation_errors_overridden": check["errors"] if allow_unvalidated else [],
            "files": [str(p) for p in written],
            "uri": obsidian_uri(md_path) if "md" in formats else None}
