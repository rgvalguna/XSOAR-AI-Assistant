"""CSV / TSV exports (process records, security logs, XQL results) as tables."""
from __future__ import annotations

import csv
import io

MAX_ROWS = 5000


def parse_csv(text: str) -> list[dict]:
    """Return [{title, headers, rows}] when the text is a delimited table, else []."""
    stripped = text.lstrip("﻿").strip()
    lines = stripped.splitlines()
    if len(lines) < 2 or stripped[:1] in "{[|#!":
        return []
    head = lines[0]
    delim = max((",", "\t", ";"), key=head.count)
    if head.count(delim) < 1 or "|" in head and head.count("|") > head.count(delim):
        return []
    try:
        rows = list(csv.reader(io.StringIO(stripped), delimiter=delim))
    except csv.Error:
        return []
    rows = [r for r in rows if any(c.strip() for c in r)]
    if len(rows) < 2:
        return []
    width = len(rows[0])
    if width < 2 or sum(1 for r in rows[1:50] if len(r) == width) < 0.8 * len(rows[1:50]):
        return []
    headers = [h.strip() for h in rows[0]]
    if len(set(headers)) != len(headers) or any(not h or len(h) > 80 for h in headers):
        return []
    body = [dict(zip(headers, (c.strip() for c in r + [""] * (width - len(r))))) for r in rows[1:MAX_ROWS + 1]]
    return [{"title": "", "headers": headers, "rows": body, "csv": True}]
