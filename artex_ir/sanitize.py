"""Local pseudonymization of evidence before it enters the vault.

Best-effort and pattern-based: it reliably handles structured fields (JSON keys,
table columns, key: value lines), e-mail addresses, internal IPs and names under
configured internal domains. It can miss identifiers buried in free text. Add
those to `sanitize.known_*` / `extra_terms` in config/artex-ir.yaml.
"""
from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path

from .vault import parse_tables, write_text

REDACTED = "[REDACTED-SECRET]"
CATEGORIES = ("HOST", "USER", "IP-INT", "DOM-INT", "EMAIL", "TERM")
TOKEN_RE = re.compile(r"\b(HOST|USER|IP-INT|DOM-INT|EMAIL|TERM)-(\d{3,})\b")

INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "fc00::/7", "fe80::/10")]
NON_ROUTABLE_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "127.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4", "::1/128", "::/128", "ff00::/8")]
INTERNAL_SUFFIXES = ("local", "lan", "corp", "internal", "intranet", "home", "localdomain", "ad")

HOST_KEYS = {"hostname", "host_name", "host", "hosts", "endpoint_name", "endpointname", "computer_name",
             "computername", "computer", "device_name", "devicename", "agent_hostname", "machine_name",
             "machine", "host_fqdn", "fqdn", "endpoint_alias", "alias", "workstation", "workstation_name",
             "dns_host_name", "netbios_name"}
USER_KEYS = {"user", "users", "username", "user_name", "account", "account_name", "logged_on_user",
             "logged_in_user", "actor_effective_username", "actor_primary_username",
             "causality_actor_effective_username", "os_actor_effective_username", "samaccountname",
             "sam_account_name", "owner", "assigned_user", "assigned_user_pretty_name", "user_id",
             "target_user", "subject_user_name", "target_user_name", "display_name", "full_name",
             "displayname", "manager", "employee"}
DOMAIN_KEYS = {"agent_device_domain", "ad_domain", "active_directory_domain", "netbios_domain",
               "user_domain", "subject_domain_name", "target_domain_name", "logon_domain"}
ENDPOINT_CONTEXT_KEYS = {"endpoint_id", "endpoint_name", "host_name", "endpoint_status"}

WELL_KNOWN = {"system", "administrator", "administrators", "local service", "network service", "root",
              "n/a", "na", "none", "null", "unknown", "public", "default", "guest", "localhost",
              "nt authority", "builtin", "everyone", "users", "true", "false", "-", "anonymous logon",
              "local system", "trustedinstaller", "all users", "default user", "workgroup", "nobody",
              "authority", "window manager", "font driver host"}
NOT_NETBIOS = {"hklm", "hkcu", "hkcr", "hku", "hkcc", "nt authority", "builtin", "nt service",
               "window manager", "font driver host", "registry", "device", "systemroot", "windows",
               "program files", "programdata", "users", "system32", "syswow64", "appdata", "temp"}

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), REDACTED),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), REDACTED),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|glpat|xox[abprs])[-_][A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9+/._~=-]{16,}"), r"\1\2" + REDACTED),
    (re.compile(r"(?i)(://[^/\s:@\"']+:)([^@\s/\"']+)(@)"), r"\1" + REDACTED + r"\3"),
    (re.compile(r"(?i)((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|client[_-]?secret|"
                r"access[_-]?key|private[_-]?key|credential|auth(?:orization)?)[\"']?\s*[:=]\s*[\"']?)"
                r"(?!\[REDACTED)([^\s\"',;|}\]]+)"), r"\1" + REDACTED),
    (re.compile(r"(?i)((?:--?|/)(?:password|passwd|pass|pw|credential)[\s:=]+[\"']?)([^\s\"']+)"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)(net\s+user\s+\S+\s+)(?!/)(\S+)(?=\s+/add)"), r"\1" + REDACTED),
    (re.compile(r"(?i)(ConvertTo-SecureString\s+(?:-String\s+)?[\"']?)([^\s\"']+)"), r"\1" + REDACTED),
]

EMAIL_RE = re.compile(r"(?<![A-Za-z0-9._%+-])([A-Za-z0-9._%+-]{1,64})@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d]|\.\d)")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])(?:f[cde][0-9a-f]{2}):[0-9A-Fa-f:]{2,39}(?![0-9A-Fa-f:])", re.I)
FQDN_RE = re.compile(r"(?<![A-Za-z0-9_.@-])([A-Za-z0-9][A-Za-z0-9-]{0,62}(?:\.[A-Za-z0-9][A-Za-z0-9-]{0,62})+)(?![A-Za-z0-9-])")
NETBIOS_USER_RE = re.compile(r"(?<![\\:/A-Za-z0-9_.-])([A-Z][A-Z0-9-]{1,14})\\{1,2}([A-Za-z0-9._$-]{2,64})(?![\\A-Za-z0-9])")
WIN_PROFILE_RE = re.compile(r"(?i)[A-Z]:\\+(?:Users|Documents and Settings)\\+([^\\/:*?\"<>|\r\n]+?)(?=\\|[\"'\s]|$)")
NIX_HOME_RE = re.compile(r"(?<![A-Za-z0-9])/(?:home|Users)/([A-Za-z0-9._-]+)")
UNC_RE = re.compile(r"(?<![\\\w.:])\\{2}(?:\\{2})?([A-Za-z0-9][A-Za-z0-9._-]{1,62})\\")
KV_RE = re.compile(r"(?im)^[\s>*-]*\**([A-Za-z][A-Za-z0-9 _.-]{1,40}?)\**\s*[:=]\s*(.+?)\s*$")


def norm_key(key: str) -> str:
    key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", str(key).strip())
    return re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_")


def ip_in(ip: str, nets) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr.version == n.version and addr in n for n in nets)


class Mapping:
    """Pseudonym <-> real value mapping for one incident. Lives only in restricted/."""

    def __init__(self, path: Path | None = None):
        self.path = Path(path) if path else None
        self.data: dict[str, dict[str, dict]] = {c: {} for c in CATEGORIES}
        if self.path and self.path.exists():
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            for cat in CATEGORIES:
                self.data[cat].update(loaded.get(cat, {}))

    def token(self, cat: str, real: str) -> str:
        key = real.lower()
        entry = self.data[cat].get(key)
        if entry is None:
            used = {e["token"] for e in self.data[cat].values()}      # aliases share a token
            entry = {"token": f"{cat}-{len(used) + 1:03d}", "real": real}
            self.data[cat][key] = entry
        return entry["token"]

    def get(self, cat: str, real: str) -> str | None:
        entry = self.data[cat].get(real.lower())
        return entry["token"] if entry else None

    def reals(self, cat: str) -> list[str]:
        return [e["real"] for e in self.data[cat].values()]

    def reverse(self) -> dict[str, str]:
        return {e["token"]: e["real"] for cat in CATEGORIES for e in self.data[cat].values()}

    def save(self) -> None:
        if self.path:
            write_text(self.path, json.dumps(self.data, indent=2, ensure_ascii=False))


class Sanitizer:
    def __init__(self, mapping: Mapping, settings: dict | None = None):
        s = settings or {}
        self.mapping = mapping
        self.internal_domains = sorted({d.lower().strip(".") for d in s.get("internal_domains", []) if d},
                                       key=len, reverse=True)
        self.nets = list(INTERNAL_NETS)
        for cidr in s.get("internal_cidrs", []) or []:
            self.nets.append(ipaddress.ip_network(cidr, strict=False))
        for h in s.get("known_hostnames", []) or []:
            self._host(h)
        for u in s.get("known_usernames", []) or []:
            self._user(u)
        for t in s.get("extra_terms", []) or []:
            if len(str(t)) >= 3:
                mapping.token("TERM", str(t))

    # ---- registration -------------------------------------------------
    def _is_internal_domain(self, name: str) -> bool:
        name = name.lower().strip(".")
        if any(name == d or name.endswith("." + d) for d in self.internal_domains):
            return True
        return "." in name and name.rsplit(".", 1)[1] in INTERNAL_SUFFIXES

    @staticmethod
    def _usable(value: str) -> bool:
        v = value.strip()
        return len(v) >= 3 and v.lower() not in WELL_KNOWN and not TOKEN_RE.fullmatch(v) \
            and REDACTED not in v and len(v) <= 128

    def _host(self, value) -> None:
        value = str(value).strip().strip("\"'")
        if ":" in value and not IPV6_RE.search(value):   # XDR "HOSTNAME:endpoint_id"
            value = value.split(":", 1)[0]
        if not self._usable(value) or IPV4_RE.fullmatch(value):
            return
        if "." in value:
            short, rest = value.split(".", 1)
            token = self.mapping.token("HOST", value)
            # Alias the short name only when it looks like a hostname ("dc01", "wks-fin-0142",
            # "fileserver"), so generic labels such as "mail" or "corp" are not masked everywhere.
            if self._usable(short) and (len(short) >= 6 or re.search(r"[\d-]", short)):
                self.mapping.data["HOST"].setdefault(short.lower(), {"token": token, "real": short})
            if "." in rest and self._usable(rest):
                self.mapping.token("DOM-INT", rest)
        else:
            self.mapping.token("HOST", value)

    def _user(self, value) -> None:
        value = str(value).strip().strip("\"'")
        if "\\" in value:
            dom, _, value = value.rpartition("\\")
            dom = dom.strip("\\")
            if self._usable(dom) and dom.lower() not in NOT_NETBIOS:
                self.mapping.token("DOM-INT", dom)
        if "@" in value:
            return  # handled as e-mail
        if self._usable(value):
            self.mapping.token("USER", value)

    def _domain(self, value) -> None:
        value = str(value).strip().strip("\"'")
        if self._usable(value) and not IPV4_RE.fullmatch(value):
            self.mapping.token("DOM-INT", value)

    def _register(self, key: str, value, endpoint_ctx: bool = False) -> None:
        k = norm_key(key)
        values = value if isinstance(value, (list, tuple)) else [value]
        for v in values:
            if not isinstance(v, (str, int, float)) or isinstance(v, bool):
                continue
            parts = re.split(r"\s*[,;]\s*", str(v)) if k in ("users", "hosts") else [str(v)]
            for part in parts:
                if k in HOST_KEYS:
                    # A bare "host" field often carries an external name (HTTP Host header, DNS
                    # query): keep those for IOC analysis unless they are under an internal domain.
                    if k == "host" and "." in part and not self._is_internal_domain(part):
                        continue
                    self._host(part)
                elif k in USER_KEYS:
                    self._user(part)
                elif k in DOMAIN_KEYS or (k == "domain" and endpoint_ctx):
                    self._domain(part)

    def _walk(self, obj) -> None:
        if isinstance(obj, dict):
            ctx = bool(ENDPOINT_CONTEXT_KEYS & {norm_key(k) for k in obj})
            for k, v in obj.items():
                if isinstance(v, (dict, list)) and not (isinstance(v, list) and all(
                        isinstance(x, (str, int, float)) for x in v)):
                    self._walk(v)
                else:
                    self._register(k, v, ctx)
        elif isinstance(obj, list):
            for item in obj:
                self._walk(item)

    def discover(self, text: str) -> None:
        from .parsers.warroom import find_json  # local import: parsers depend on vault only
        for obj in find_json(text):
            self._walk(obj)
        from .parsers.csvlog import parse_csv
        for table in parse_tables(text) + parse_csv(text):
            ctx = bool(ENDPOINT_CONTEXT_KEYS & {norm_key(h) for h in table["headers"]})
            for row in table["rows"]:
                for header, cell in row.items():
                    self._register(header, cell, ctx)
        for m in KV_RE.finditer(text):
            if norm_key(m.group(1)) in HOST_KEYS | USER_KEYS | DOMAIN_KEYS:
                first = re.split(r"[\s(,;]", m.group(2).strip().strip("\"',"))[0]
                self._register(m.group(1), first)
        for m in WIN_PROFILE_RE.finditer(text):
            self._user(m.group(1))
        for m in NIX_HOME_RE.finditer(text):
            self._user(m.group(1))
        for m in UNC_RE.finditer(text):                 # \\server\share (also JSON-escaped)
            self._host(m.group(1))
        for m in NETBIOS_USER_RE.finditer(text):
            dom, user = m.group(1), m.group(2)
            if dom.lower() in NOT_NETBIOS or "." in user and user.rsplit(".", 1)[1].lower() in (
                    "exe", "dll", "sys", "ps1", "bat", "cmd", "txt", "log", "dat", "tmp", "lnk"):
                continue
            self.mapping.token("DOM-INT", dom)
            self._user(user)
        for m in FQDN_RE.finditer(text):
            name = m.group(1)
            if self._is_internal_domain(name) and not IPV4_RE.fullmatch(name):
                if any(name.lower() == d for d in self.internal_domains) or self.mapping.get("DOM-INT", name):
                    self.mapping.token("DOM-INT", name)
                elif not self.mapping.get("HOST", name):
                    self._host(name)
        for m in EMAIL_RE.finditer(text):
            if self._is_internal_domain(m.group(2)):
                self.mapping.token("EMAIL", m.group(0))
                self._user(m.group(1))

    # ---- replacement --------------------------------------------------
    def sanitize(self, text: str) -> tuple[str, dict]:
        stats = {"secrets": 0}
        for pattern, repl in SECRET_PATTERNS:
            text, n = pattern.subn(repl, text)
            stats["secrets"] += n
        self.discover(text)

        def email_sub(m):
            tok = self.mapping.get("EMAIL", m.group(0))
            return tok or m.group(0)
        text = EMAIL_RE.sub(email_sub, text)

        lookup: dict[str, str] = {}
        for cat in ("HOST", "DOM-INT", "USER", "TERM"):
            for key, entry in self.mapping.data[cat].items():
                lookup.setdefault(key, entry["token"])
        for dom in self.internal_domains:
            lookup.setdefault(dom, self.mapping.token("DOM-INT", dom))
        if lookup:
            alt = "|".join(re.escape(k) for k in sorted(lookup, key=len, reverse=True))
            big = re.compile(rf"(?<![A-Za-z0-9])(?:{alt})(?![A-Za-z0-9])", re.I)
            text = big.sub(lambda m: lookup[m.group(0).lower()], text)

        def ip_sub(m):
            return self.mapping.token("IP-INT", m.group(0)) if ip_in(m.group(0), self.nets) else m.group(0)
        text = IPV4_RE.sub(ip_sub, text)
        text = IPV6_RE.sub(ip_sub, text)

        for cat in CATEGORIES:
            stats[cat] = len({m.group(0) for m in TOKEN_RE.finditer(text) if m.group(1) == cat})
        return text, stats

    def leaks(self, text: str) -> int:
        """Count registered real values still present in sanitized text (should be 0)."""
        reals = [r for cat in CATEGORIES for r in self.mapping.reals(cat)]
        reals = [r for r in reals if len(r) >= 3]
        if not reals:
            return 0
        alt = "|".join(re.escape(r) for r in sorted(reals, key=len, reverse=True))
        return len(re.findall(rf"(?<![A-Za-z0-9])(?:{alt})(?![A-Za-z0-9])", text, flags=re.I))


def reidentify(text: str, mapping: Mapping) -> str:
    rev = mapping.reverse()
    return TOKEN_RE.sub(lambda m: rev.get(m.group(0), m.group(0)), text)
