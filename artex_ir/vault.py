"""Vault I/O. Every record is a Markdown note with YAML frontmatter (Obsidian Properties)."""
from __future__ import annotations

import datetime as dt
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote

import yaml

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
LINK_RE = re.compile(r"\[\[([^\]|#]+)(?:#[^\]|]*)?(?:\|[^\]]*)?\]\]")

LOCAL_CONFIG = "artex-ir.local.yaml"

DEFAULT_SETTINGS = {
    "platform": "xsoar6",
    "vault_path": "vault",
    "restricted_path": "restricted",
    "production_api_enabled": False,
    "sanitize": {
        "internal_domains": [],
        "internal_cidrs": [],
        "known_hostnames": [],
        "known_usernames": [],
        "extra_terms": [],
        "mask_external_iocs": False,
    },
}


class ArtexError(Exception):
    """User-facing error. Messages must never contain raw evidence."""


@dataclass
class Config:
    root: Path
    settings: dict = field(default_factory=dict)

    @classmethod
    def load(cls, root: str | os.PathLike | None = None) -> "Config":
        base = Path(root or os.environ.get("ARTEX_IR_ROOT") or Path(__file__).resolve().parent.parent)
        settings = {k: (dict(v) if isinstance(v, dict) else v) for k, v in DEFAULT_SETTINGS.items()}
        # artex-ir.yaml is the shared, committed config; artex-ir.local.yaml (git-ignored) holds
        # this machine's values - vault path, real hostnames, domains - and overrides it.
        for name in ("artex-ir.yaml", LOCAL_CONFIG):
            cfg_file = base / "config" / name
            if not cfg_file.exists():
                continue
            loaded = yaml.safe_load(cfg_file.read_text(encoding="utf-8")) or {}
            for key, value in loaded.items():
                if isinstance(value, dict) and isinstance(settings.get(key), dict):
                    settings[key].update(value)
                else:
                    settings[key] = value
        return cls(root=base, settings=settings)

    def _resolve(self, value: str) -> Path:
        p = Path(value)
        return p if p.is_absolute() else self.root / p

    @property
    def vault(self) -> Path:
        return self._resolve(self.settings["vault_path"])

    @property
    def obsidian_root(self) -> Path:
        """The Obsidian vault that contains the ARTEX-IR folder (itself, or an ancestor with .obsidian)."""
        for candidate in (self.vault, *self.vault.parents):
            if (candidate / ".obsidian").is_dir():
                return candidate
        return self.vault

    @property
    def vault_folder(self) -> str:
        """ARTEX-IR folder relative to the Obsidian vault root ('' when it is the root)."""
        rel = self.vault.relative_to(self.obsidian_root).as_posix()
        return "" if rel == "." else rel

    @property
    def restricted(self) -> Path:
        return self._resolve(self.settings["restricted_path"])


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_id(iid: str) -> str:
    if not ID_RE.match(iid or ""):
        raise ArtexError("Incident ID must be 1-64 characters of letters, digits, '-' or '_'.")
    return iid


def link(name: str) -> str:
    return f"[[{name}]]"


def unlink(value: str) -> str:
    m = LINK_RE.search(str(value))
    return m.group(1).strip() if m else str(value).strip()


def links_in(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for v in value:
            out.extend(links_in(v))
        return out
    return [m.group(1).strip() for m in LINK_RE.finditer(str(value))]


def read_note(path: Path) -> tuple[dict, str]:
    text = Path(path).read_text(encoding="utf-8")
    if text.startswith("---\n") or text.startswith("---\r\n"):
        m = re.search(r"^---\s*$", text[3:], flags=re.M)
        if m:
            raw = text[3 : 3 + m.start()]
            body = text[3 + m.end() :].lstrip("\r\n")
            try:
                meta = yaml.safe_load(raw) or {}
            except yaml.YAMLError as exc:
                raise ArtexError(f"Invalid frontmatter in {Path(path).name}: {type(exc).__name__}") from None
            if not isinstance(meta, dict):
                raise ArtexError(f"Frontmatter in {Path(path).name} is not a mapping.")
            return meta, body
    return {}, text


def write_note(path: Path, meta: dict, body: str) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    front = yaml.safe_dump(meta, sort_keys=False, allow_unicode=True, default_flow_style=False, width=10000)
    write_text(path, f"---\n{front}---\n\n{body.rstrip()}\n")
    return path


def write_text(path: Path, text: str) -> Path:
    """Atomic write: temp file in the same directory, then replace."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-", suffix=path.suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return path


def obsidian_uri(path: Path) -> str:
    return "obsidian://open?path=" + quote(str(Path(path).resolve()), safe="")


def md_cell(value, limit: int = 200) -> str:
    """Render an evidence-derived value as an inert table cell (inline code)."""
    if value is None or value == "":
        return ""
    if isinstance(value, (list, tuple)):
        value = ", ".join(str(v) for v in value)
    text = re.sub(r"\s+", " ", str(value)).replace("`", "'").strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return "`" + text.replace("|", "\\|") + "`" if text else ""


def md_table(headers: list[str], rows: list[list], raw_cols: set[int] | None = None) -> str:
    """Markdown table. Columns listed in raw_cols are emitted as-is (for wikilinks)."""
    raw_cols = raw_cols or set()
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join(" --- " for _ in headers) + "|"]
    for row in rows:
        cells = [str(c) if i in raw_cols else md_cell(c) for i, c in enumerate(row)]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def fenced(text: str, lang: str = "text") -> str:
    """Fence untrusted text with a fence longer than any backtick run inside it."""
    longest = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}{lang}\n{text.rstrip()}\n{fence}"


def split_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith("\\|"):
        line = line[:-1]
    return [c.replace("\\|", "|").strip() for c in re.split(r"(?<!\\)\|", line)]


SEP_RE = re.compile(r"^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$")


def parse_tables(text: str) -> list[dict]:
    """Find Markdown tables. Returns [{title, headers, rows:[{header: cell}]}]."""
    lines = text.splitlines()
    tables, i, title = [], 0, ""
    while i < len(lines):
        line = lines[i]
        h = re.match(r"^\s{0,3}#{1,6}\s+(.*)$", line)
        if h:
            title = h.group(1).strip()
        if "|" in line and i + 1 < len(lines) and "-" in lines[i + 1] and SEP_RE.match(lines[i + 1]):
            headers = split_row(line)
            rows, j = [], i + 2
            while j < len(lines) and "|" in lines[j] and lines[j].strip():
                cells = split_row(lines[j])
                cells += [""] * (len(headers) - len(cells))
                rows.append(dict(zip(headers, cells)))
                j += 1
            tables.append({"title": title, "headers": headers, "rows": rows})
            i = j
            continue
        i += 1
    return tables
