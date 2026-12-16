"""Attack Flow canvas (JSON Canvas format, Obsidian core Canvas plugin)."""
from __future__ import annotations

import json

from .vault import links_in, read_note, write_text

W, H, GAP_Y, GAP_X = 340, 110, 150, 460
STATUS_COLOR = {"confirmed": "1", "suspected": "2", "assumption": "3", "missing": "6", "unknown": "6"}
MAX_IOCS = 30


def write(inc) -> None:
    from .records import incident_iocs  # avoid import cycle
    vault = inc.cfg.vault
    nodes, edges, ids = [], [], {}

    root = inc.cfg.obsidian_root          # canvas file paths are relative to the Obsidian vault root

    def rel(path) -> str:
        return path.relative_to(root).as_posix()

    def column(col: int, items: list[tuple], color_of) -> None:
        for row, (name, path) in enumerate(items):
            ids[name] = f"n{len(nodes)}"
            node = {"id": ids[name], "type": "file", "file": rel(path), "x": col * GAP_X,
                    "y": row * GAP_Y, "width": W, "height": H}
            color = color_of(name)
            if color:
                node["color"] = color
            nodes.append(node)

    def label(col: int, text: str) -> None:
        nodes.append({"id": f"h{col}", "type": "text", "text": f"## {text}", "x": col * GAP_X, "y": -90,
                      "width": W, "height": 60})

    def edge(a: str, b: str, text: str = "") -> None:
        if a in ids and b in ids:
            e = {"id": f"e{len(edges)}", "fromNode": ids[a], "fromSide": "right", "toNode": ids[b],
                 "toSide": "left"}
            if text:
                e["label"] = text
            edges.append(e)

    evidence = inc.notes("evidence")
    findings = inc.notes("finding")
    entity_dir = inc.dir / "Entities"
    entities = [(p.stem, p) + (read_note(p)[0],) for p in sorted(entity_dir.glob("*.md"))] if entity_dir.exists() else []
    entities = [e for e in entities if e[2].get("kind") in ("host", "user")][:25]
    iocs = incident_iocs(inc)[:MAX_IOCS]
    status = {m["id"]: m.get("status") for _, m, _ in findings}
    techniques = sorted({t for _, m, _ in findings for t in links_in(m.get("techniques"))})

    for col, text in enumerate(["Entities", "Evidence", "Findings", "ATT&CK", "IOCs"]):
        label(col, text)
    column(0, [(n, p) for n, p, _ in entities], lambda n: "4")
    column(1, [(m["id"], p) for p, m, _ in evidence], lambda n: None)
    column(2, [(m["id"], p) for p, m, _ in findings], lambda n: STATUS_COLOR.get(status.get(n)))
    column(3, [(t, vault / "KB" / "MITRE" / f"{t}.md") for t in techniques], lambda n: "5")
    column(4, [(i["name"], vault / "IOCs" / f"{i['name']}.md") for i in iocs], lambda n: None)

    for name, _, meta in entities:
        for ev in links_in(meta.get("evidence")):
            edge(name, ev)
    for _, m, _ in findings:
        for ev in links_in(m.get("evidence")):
            edge(ev, m["id"], "supports")
        for t in links_in(m.get("techniques")):
            edge(m["id"], t)
    # IOC column sits right of ATT&CK; link each IOC from the first finding citing its evidence, else skip.
    for i in iocs:
        for _, m, _ in findings:
            if set(i["evidence"]) & set(links_in(m.get("evidence"))):
                edge(m["id"], i["name"])
                break
    write_text(inc.canvas_path, json.dumps({"nodes": nodes, "edges": edges}, indent=1))
