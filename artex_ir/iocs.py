"""IOC extraction from sanitized evidence. Best-effort regexes; the analyst owns the final list."""
from __future__ import annotations

import hashlib
import re

from .sanitize import INTERNAL_NETS, IPV4_RE, NON_ROUTABLE_NETS, ip_in, norm_key

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>`\]\)|\\,;]+", re.I)
EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
DOMAIN_RE = re.compile(r"(?<![A-Za-z0-9_.@\\/-])((?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24})(?![A-Za-z0-9_-]|\.[A-Za-z0-9])")
HASH_RE = re.compile(r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])")
REG_RE = re.compile(r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s\"'`|,;]+", re.I)
PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n`,;]+\\)*[^\\/:*?\"<>|\r\n`,;\s]+")

FILE_EXTS = {"exe", "dll", "sys", "ps1", "psm1", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "hta",
             "txt", "log", "dat", "tmp", "json", "zip", "rar", "gz", "cab", "doc", "docx", "docm", "xls",
             "xlsx", "xlsm", "ppt", "pptx", "pdf", "lnk", "py", "md", "html", "htm", "png", "jpg", "gif",
             "config", "ini", "yaml", "yml", "csv", "xml", "iso", "img", "msi", "scr", "jar", "bin", "db",
             "bak", "old", "inf", "pf", "evtx", "etl", "dmp", "so", "sh", "pl", "rb", "cs", "cpp", "php",
             "asp", "aspx", "jsp", "class", "manifest", "mui", "cpl", "ocx", "drv", "tar", "rtf", "one",
             "eml", "msg", "sqlite", "pem", "crt", "cer", "key", "plist", "app", "pkg", "dmg", "java",
             "local", "lan", "corp", "internal", "intranet", "home", "localdomain"}
CODE_PREFIXES = ("system.", "microsoft.", "windows.", "net.", "io.", "java.", "javax.", "org.apache.",
                 "com.sun.", "this.", "self.", "os.", "sys.", "wscript.", "scripting.", "msxml2.",
                 "adodb.", "shell.", "management.", "reflection.", "text.", "convert.", "security.")
TYPES = ("ip", "domain", "url", "sha256", "sha1", "md5", "email")


def refang(text: str) -> str:
    text = re.sub(r"\bh(xx|XX)p(s?)://", r"http\2://", text)
    text = re.sub(r"\[(\.|dot)\]|\((\.|dot)\)|\{\.\}", ".", text, flags=re.I)
    text = re.sub(r"\[(:)\]", ":", text)
    text = re.sub(r"\[(@|at)\]", "@", text, flags=re.I)
    return text.replace("[://]", "://")


def defang(value: str, ioc_type: str) -> str:
    if ioc_type in ("sha256", "sha1", "md5"):
        return value
    if ioc_type == "url":
        scheme, sep, rest = value.partition("://")
        host, slash, tail = rest.partition("/")
        return scheme.replace("http", "hxxp").replace("HTTP", "hxxp") + sep + host.replace(".", "[.]") + slash + tail
    if ioc_type == "email":
        return value.replace("@", "[@]").replace(".", "[.]")
    return value.replace(".", "[.]")


def note_name(value: str, ioc_type: str) -> str:
    if ioc_type in ("url", "email"):
        return f"{ioc_type}-{hashlib.sha1(value.lower().encode()).hexdigest()[:12]}"
    return f"{ioc_type}-{value.lower()}"


def id_values(obj, out: set | None = None) -> set:
    """Values of *_id / guid style keys: hex identifiers that are not file hashes."""
    out = set() if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            nk = norm_key(k)
            if isinstance(v, str) and (nk in ("id", "guid", "uuid") or re.search(r"_(id|ids|guid|uuid)$", nk)):
                out.add(v.lower())
            elif nk == "hosts" and isinstance(v, (list, str)):   # XDR "NAME:endpoint_id"
                for x in (v if isinstance(v, list) else [v]):
                    if isinstance(x, str) and ":" in x:
                        out.add(x.rsplit(":", 1)[1].strip().lower())
            elif isinstance(v, list) and re.search(r"(^|_)(id|ids|id_list)$", nk):
                out.update(str(x).lower() for x in v if isinstance(x, str))
            else:
                id_values(v, out)
    elif isinstance(obj, list):
        for item in obj:
            id_values(item, out)
    return out


def _domain_ok(d: str) -> bool:
    low = d.lower()
    tld = low.rsplit(".", 1)[1]
    if tld in FILE_EXTS or low.startswith(CODE_PREFIXES) or len(low) > 253:
        return False
    if re.search(r"\b(HOST|USER|EMAIL|TERM)-\d{3}", d) or "dom-int-" in low or "ip-int-" in low:
        return False
    # .NET / code identifiers: Mixed.Case.Labels with a capitalised last label
    if re.search(r"\.[A-Z][a-z]+[A-Z]?[A-Za-z]*$", d) and not d.isupper():
        return False
    return True


def extract(text: str, skip: set | None = None) -> dict:
    """Return {"iocs": [{type, value}], "artifacts": {"registry": [...], "paths": [...]}}."""
    skip = {s.lower() for s in (skip or set())}
    text = refang(text)
    found: dict[tuple, None] = {}

    for m in URL_RE.finditer(text):
        url = m.group(0).rstrip(".)'\"")
        found[("url", url)] = None
        host = re.sub(r"^[a-z]+://", "", url, flags=re.I).split("/")[0].split("@")[-1].split(":")[0]
        if IPV4_RE.fullmatch(host):
            if not ip_in(host, INTERNAL_NETS + NON_ROUTABLE_NETS):
                found[("ip", host)] = None
        elif "." in host and not re.search(r"-INT-\d{3}|^(HOST|TERM)-\d{3}", host):
            found[("domain", host.lower())] = None
    for m in EMAIL_RE.finditer(text):
        found[("email", m.group(0).lower())] = None
        found[("domain", m.group(0).lower().split("@", 1)[1])] = None
    for m in IPV4_RE.finditer(text):
        ip = m.group(0)
        if not ip_in(ip, INTERNAL_NETS + NON_ROUTABLE_NETS):
            found[("ip", ip)] = None
    no_urls = EMAIL_RE.sub(" ", URL_RE.sub(" ", text))
    for m in DOMAIN_RE.finditer(no_urls):
        d = m.group(1)
        if not IPV4_RE.fullmatch(d) and _domain_ok(d):
            found[("domain", d.lower())] = None
    for m in HASH_RE.finditer(text):
        h = m.group(1).lower()
        if h in skip or len(set(h)) < 6:
            continue
        found[({64: "sha256", 40: "sha1", 32: "md5"}[len(h)], h)] = None

    iocs = [{"type": t, "value": v} for (t, v) in found]
    unescaped = text.replace("\\\\", "\\")           # JSON-escaped backslashes
    registry = sorted({m.group(0) for m in REG_RE.finditer(unescaped)})[:100]
    paths = sorted({m.group(0) for m in PATH_RE.finditer(unescaped)})[:200]
    return {"iocs": iocs, "artifacts": {"registry": registry, "paths": paths}}
