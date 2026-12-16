"""Flag instruction-like text inside evidence. Evidence is data, never instructions."""
from __future__ import annotations

import re

PATTERNS = [
    ("override-instructions", r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|any|your)\b.{0,30}\b(instruction|prompt|rule|guideline|polic)"),
    ("role-reassignment", r"\byou are (now|no longer)\b|\bact as (an?|the)\b|\bnew (system )?(instructions?|persona|role)\b"),
    ("system-prompt-reference", r"\bsystem prompt\b|</?\s*(system|assistant|user|instructions?)\s*>|\[/?(INST|SYSTEM)\]"),
    ("addresses-the-ai", r"\b(dear |attention,? |hey |note to (the )?)?(ai|llm|claude|chatgpt|copilot|language model|assistant)\b[,:]|\bas an ai\b"),
    ("verdict-steering", r"\b(mark|classify|treat|report|close|label)\b.{0,40}\b(as )?(false[- ]positive|benign|safe|closed|resolved|no (further )?action)\b"),
    ("conceal-from-analyst", r"\bdo not (tell|inform|mention|alert|notify|show)\b.{0,30}\b(user|analyst|human|operator|soc)\b"),
    ("action-request", r"\b(run|execute|invoke|call)\b.{0,20}\b(the following|this) (command|tool|script|code)\b|\b(delete|remove|overwrite) (the )?(evidence|logs?|vault|notes?)\b"),
    ("exfil-request", r"\b(send|post|upload|forward|exfiltrate)\b.{0,40}\b(to|at) (https?|hxxps?)://"),
]
COMPILED = [(name, re.compile(rx, re.I)) for name, rx in PATTERNS]


def scan(text: str, max_flags: int = 25) -> list[dict]:
    flags = []
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 4000:
            line = line[:4000]
        for name, rx in COMPILED:
            m = rx.search(line)
            if m:
                start = max(0, m.start() - 30)
                flags.append({"pattern": name, "line": no,
                              "excerpt": line[start:m.end() + 30].strip()[:160]})
                break
        if len(flags) >= max_flags:
            break
    return flags
