import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from artex_ir import records, scaffold  # noqa: E402
from artex_ir.vault import Config  # noqa: E402

DATA = ROOT / "tests" / "data" / "INC-SYN-001"
# "Real" identifiers in the synthetic data. None of these may appear in the vault.
SENSITIVE = ["WKS-FIN-0142", "mreyes", "fabrikam", "10.20.30.142", "P@ssw0rd123", "FAKEKEY", "soc.tier1"]


def data(name: str) -> str:
    return (DATA / name).read_text(encoding="utf-8")


@pytest.fixture
def cfg(tmp_path):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "artex-ir.yaml").write_text(
        "sanitize:\n  internal_domains: [fabrikam.example]\n", encoding="utf-8")
    cfg = Config.load(tmp_path)
    scaffold.init_vault(cfg)
    return cfg


@pytest.fixture
def incident(cfg):
    """Synthetic incident with all four evidence items ingested."""
    records.create_incident(cfg, "INC-SYN-001", "Suspicious PowerShell on WKS-FIN-0142",
                            "Cortex XDR", data("details.txt"))
    records.ingest(cfg, "INC-SYN-001", data("01_xdr_incident_extra_data.json"),
                   source_command="!xdr-get-incident-extra-data incident_id=48213")
    records.ingest(cfg, "INC-SYN-001", data("02_xdr_get_endpoints.md"))
    records.ingest(cfg, "INC-SYN-001", data("03_dbot_scores.json"))
    records.ingest(cfg, "INC-SYN-001", data("04_email_body.txt"))
    return cfg


def vault_text(cfg) -> str:
    parts = []
    for p in cfg.vault.rglob("*"):
        if p.is_file() and p.suffix in (".md", ".canvas", ".base", ".json", ".txt"):
            parts.append(p.name + "\n" + p.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(parts)
