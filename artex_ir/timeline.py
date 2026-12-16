"""Timeline: UTC normalization, ordering, gap detection. `<ID> Timeline.md` is the source of truth."""
from __future__ import annotations

import datetime as dt
import re

from .vault import md_cell, parse_tables

HEADERS = ["Time (UTC)", "Event", "Source", "Certainty"]
CERTAINTY = ("confirmed", "suspected", "assumption")
FORMATS = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%d/%m/%Y %H:%M:%S",
           "%m/%d/%Y %H:%M:%S", "%b %d %Y %H:%M:%S", "%b %d, %Y %H:%M:%S", "%d %b %Y %H:%M:%S",
           "%Y-%m-%d"]


def to_utc(value) -> tuple[str | None, bool]:
    """Return (ISO-8601 UTC string, tz_assumed). None if the value is not a timestamp."""
    if value is None or isinstance(value, bool):
        return None, False
    if isinstance(value, (int, float)) or re.fullmatch(r"\d{10,16}(\.\d+)?", str(value).strip()):
        num = float(value)
        if num > 1e14:
            num /= 1e6
        elif num > 1e11:
            num /= 1e3
        if not 946684800 <= num <= 4102444800:   # 2000-01-01 .. 2100-01-01
            return None, False
        return dt.datetime.fromtimestamp(num, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), False
    text = str(value).strip()
    parsed = None
    try:
        iso = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00").replace(" UTC", "+00:00"))
        parsed = dt.datetime.fromisoformat(iso)
    except ValueError:
        for fmt in FORMATS:
            try:
                parsed = dt.datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
    if parsed is None:
        return None, False
    assumed = parsed.tzinfo is None
    if assumed:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), assumed


def parse_events(body: str) -> list[dict]:
    for table in parse_tables(body):
        if table["headers"][:2] == HEADERS[:2]:
            events = []
            for row in table["rows"]:
                time = row.get(HEADERS[0], "").strip("` ")
                if not time:
                    continue
                events.append({"time": time, "event": row.get(HEADERS[1], "").strip("` "),
                               "source": row.get(HEADERS[2], "").strip(),
                               "certainty": row.get(HEADERS[3], "").strip("` ") or "suspected"})
            return events
    return []


def sort_events(events: list[dict]) -> list[dict]:
    seen, out = set(), []
    for e in sorted(events, key=lambda e: (e["time"], e["event"])):
        key = (e["time"], e["event"].lower())
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out


def gaps(events: list[dict], threshold_minutes: int = 60) -> list[dict]:
    out = []
    times = []
    for e in events:
        try:
            times.append(dt.datetime.strptime(e["time"], "%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            continue
    for a, b in zip(times, times[1:]):
        minutes = int((b - a).total_seconds() // 60)
        if minutes >= threshold_minutes:
            out.append({"from": a.strftime("%Y-%m-%dT%H:%M:%SZ"), "to": b.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "minutes": minutes})
    return out


def render(events: list[dict], gap_list: list[dict]) -> str:
    lines = ["| " + " | ".join(HEADERS) + " |", "| --- | --- | --- | --- |"]
    for e in events:
        source = e.get("source", "")
        if not source.startswith("[["):
            source = md_cell(source)
        lines.append(f"| {e['time']} | {md_cell(e['event'], 400)} | {source} | {e.get('certainty', 'suspected')} |")
    out = "\n".join(lines)
    if gap_list:
        out += "\n\n## Gaps of one hour or more\n\n" + "\n".join(
            f"- {g['from']} → {g['to']} ({g['minutes']} min with no recorded event)" for g in gap_list)
    return out
