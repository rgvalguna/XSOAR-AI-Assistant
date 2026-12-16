"""Try a local model on the synthetic incidents and print what it produced.

    .venv/Scripts/python tools/eval_local.py qwen3:8b [more models...]

Runs in a temporary workspace; your vault is not touched. Use it when choosing or changing
local_mode.model: read the accepted findings and judge them against tests/data/.
"""
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from artex_ir import records, report, scaffold  # noqa: E402
from artex_ir.local import orchestrator  # noqa: E402
from artex_ir.vault import ArtexError, Config  # noqa: E402

DATA = ROOT / "tests" / "data"
CASES = {
    "INC-SYN-001": ("Suspicious PowerShell from Office document",
                    ["01_xdr_incident_extra_data.json", "02_xdr_get_endpoints.md", "03_dbot_scores.json", "04_email_body.txt"]),
    "INC-SYN-002": ("PowerShell execution policy bypass on server",
                    ["01_xdr_alerts.json", "02_process_export.csv"]),
}


def run(model: str) -> None:
    tmp = Path(tempfile.mkdtemp(prefix="artex-eval-"))
    (tmp / "config").mkdir()
    (tmp / "config" / "artex-ir.yaml").write_text(
        "sanitize:\n  internal_domains: [fabrikam.example]\n  extra_terms: ['Maria Reyes']\n", encoding="utf-8")
    cfg = Config.load(tmp)
    scaffold.init_vault(cfg)
    print(f"\n{'=' * 78}\nMODEL {model}\n{'=' * 78}")
    for iid, (title, files) in CASES.items():
        records.create_incident(cfg, iid, title, "Cortex XDR", (DATA / iid / "details.txt").read_text(encoding="utf-8"))
        for name in files:
            records.ingest(cfg, iid, (DATA / iid / name).read_text(encoding="utf-8"))
        started = time.time()
        try:
            out = orchestrator.run_step(cfg, iid, "analyze", model)
        except ArtexError as exc:
            print(f"{iid}: FAILED: {exc}")
            continue
        st = records.status(cfg, iid)
        print(f"\n--- {iid}: {time.time() - started:.0f} s, {out['model_calls']} model calls, tokens {out['tokens']}")
        for r in out["ran"]:
            line = f"  {r['agent']}: {r['state']}"
            if "accepted" in r:
                line += f" accepted={len(r['accepted'])} rejected={len(r['rejected'])}"
            if r.get("severity"):
                line += f" severity={r['severity']} confidence={r['confidence']} dropped={[d['field'] for d in r['dropped_fields']]}"
            if r.get("command_line") or r.get("note"):
                line += f" -> {r.get('command_line') or r.get('note')}"
            print(line)
            for rej in r.get("rejected", []):
                print(f"      REJECTED {rej['title'][:90]} :: {'; '.join(rej['errors'])[:140]}")
        print("  FINDINGS WRITTEN")
        for f in st["findings"]:
            print(f"    [{f['status']:<10}] {f['title'][:120]}  ev={[e[-5:] for e in f['evidence']]} tech={f['techniques']}")
        latest = st["latest_assessment"] or {}
        print(f"  ASSESSMENT classification={latest.get('classification')!r} vector={latest.get('attack_vector')!r} "
              f"({latest.get('attack_vector_status')})")
        print("  " + latest.get("text", "").replace("\n", "\n  ")[:1400])
        print(f"  VALIDATION ok={out['validation']['ok']} errors={out['validation']['errors'][:3]}")
        try:
            llm = orchestrator.client(cfg, model)
            text, spot = orchestrator.narrative(cfg, iid, "spot", llm, "supervisors")
            md, _ = report.render_markdown(cfg, iid, "spot", text, spot)
            print("  SPOT REPORT\n  " + md.replace("\n", "\n  ")[:1800])
        except ArtexError as exc:
            print(f"  spot report failed: {exc}")
    try:
        ps = subprocess.run(["ollama", "ps"], capture_output=True, text=True, timeout=10).stdout
        print("\nollama ps:\n" + ps)
    except Exception:
        pass


if __name__ == "__main__":
    for m in sys.argv[1:] or ["qwen3:8b"]:
        run(m)
