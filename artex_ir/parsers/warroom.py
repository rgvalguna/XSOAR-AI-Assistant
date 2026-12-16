"""Generic Cortex XSOAR 6 War Room parser: !commands, Markdown tables, JSON context, key: value lines."""
from __future__ import annotations

import json
import re

from ..vault import parse_tables
from .csvlog import parse_csv

COMMAND_RE = re.compile(r"(?m)^\s*(?:>\s*)?!([A-Za-z][\w-]*)((?:[ \t]+\S+)*)\s*$")
KV_RE = re.compile(r"(?m)^[\s>*-]*\**([A-Za-z][A-Za-z0-9 _./-]{1,48}?)\**\s*:\s+(\S.*?)\s*$")
FENCE_RE = re.compile(r"```(?:json)?\s*\n(.*?)```", re.S)


def find_json(text: str, max_docs: int = 50) -> list:
    """Return JSON objects/arrays embedded in text (whole document, fenced blocks, or inline)."""
    stripped = text.strip()
    if stripped[:1] in "{[":
        try:
            return [json.loads(stripped)]
        except ValueError:
            pass
    docs = []
    for m in FENCE_RE.finditer(text):
        try:
            docs.append(json.loads(m.group(1)))
        except ValueError:
            continue
    if docs:
        return docs[:max_docs]
    decoder = json.JSONDecoder()
    pos = 0
    for m in re.finditer(r"(?m)(?:^|(?<=[\s:=]))[{\[]", text):
        if m.start() < pos:
            continue
        try:
            obj, end = decoder.raw_decode(text, m.start())
        except ValueError:
            continue
        pos = end
        if isinstance(obj, dict) and obj or (
                isinstance(obj, list) and obj and all(isinstance(x, dict) for x in obj)):
            docs.append(obj)
            if len(docs) >= max_docs:
                break
    return docs


def parse(text: str) -> dict:
    commands = [{"name": m.group(1), "args": m.group(2).strip()} for m in COMMAND_RE.finditer(text)]
    docs = find_json(text)
    tables = parse_tables(text)
    if not tables and not docs:
        tables = parse_csv(text)
    kv = {}
    if not docs:
        for m in KV_RE.finditer(text):
            if "|" not in m.group(0):
                kv.setdefault(m.group(1).strip(), m.group(2).strip())
    return {"commands": commands, "tables": tables, "json": docs, "kv": kv}


def walk_dicts(obj):
    """Yield every dict nested anywhere inside obj."""
    if isinstance(obj, dict):
        yield obj
        for v in obj.values():
            yield from walk_dicts(v)
    elif isinstance(obj, list):
        for item in obj:
            yield from walk_dicts(item)
