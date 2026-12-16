# ARTEX-IR installation

Everything below is already done on this workstation. Use it to rebuild or to set up another machine.

## Requirements

| Component | Needed for | Notes |
| --- | --- | --- |
| Python 3.11+ | The engine | 3.14 is what it was built and tested on |
| Claude Code with a Claude subscription | Claude engine | No API key |
| Obsidian 1.9+ | Reading the record, dashboards | Core plugins only: Properties, Bases, Canvas, Graph |
| Ollama | Local engine (optional) | About 5 GB per model; an 8 GB GPU runs 7-8B models |

## 1. Engine

```bash
cd "d:/Projects/XSOAR AI Assistant"
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[dev]"
.venv/Scripts/python -m pytest
```

All tests should pass. They use synthetic data and a fake model server; they need neither Claude nor Ollama.

## 2. Configuration

Copy [config/artex-ir.local.example.yaml](../config/artex-ir.local.example.yaml) to `config/artex-ir.local.yaml` and set your values there. Git ignores that file, so your vault path and real hostnames, users and domains stay off GitHub. It overrides the shared defaults in [config/artex-ir.yaml](../config/artex-ir.yaml); edit the shared file only for settings you want to publish.

Settings:

- `vault_path`: where the record lives. Either a folder inside an existing Obsidian vault (current setup) or a folder of its own.
- `sanitize.internal_domains`: your organization's domain suffixes. **Set this before ingesting real data.**
- `sanitize.internal_cidrs`: internal ranges beyond RFC1918.
- `sanitize.known_hostnames`, `known_usernames`, `extra_terms`: names that must always be masked, including people's names and site codes that appear in free text.
- `local_mode.model`: the Ollama model.
- `retention.raw_days`: age after which `retention` lists raw evidence for review. Nothing is deleted automatically.

Leave `production_api_enabled`, `external_enrichment_enabled` and `local_mode.allow_remote` as `false`.

## 3. Vault

```bash
.venv/Scripts/python -m artex_ir init-vault
.venv/Scripts/python -m artex_ir mitre update     # optional: refresh the bundled ATT&CK index
```

Creates the folder structure, dashboards, command reference (37 commands, all unverified) and knowledge-base notes. Existing files are never overwritten, so re-running it is safe.

In Obsidian open the vault and go to `ARTEX-IR/Home`. If the vault is a folder inside your personal vault, your Obsidian settings are not changed. Optional:

- Graph colours: add groups with queries `tag:#ir/incident`, `tag:#ir/status/confirmed`, `tag:#ir/evidence`, `tag:#ir/ioc`, `tag:#ir/task`.
- Templates: set the templates folder to `ARTEX-IR/Templates`.

Keep the vault out of Obsidian Sync and cloud-synced folders, or exclude the `ARTEX-IR` folder.

## 4. Claude engine

Open the project folder in Claude Code. On first use it asks you to approve the project hook ([guard_raw.py](../.claude/hooks/guard_raw.py)); approve it.

Because the vault is outside the project folder, Claude Code asks before reading it. To stop the prompts, run once per session:

```
/add-dir "<your vault_path>"
```

Type `/` to see the commands: `/new`, `/triage`, `/analyze`, `/next`, `/interpret`, `/timeline`, `/gaps`, `/risk`, `/spotreport`, `/report`, `/brief`, `/closure`, `/switch`, `/history`, `/ir-endpoint`, `/ir-malware`, `/ir-ioc`, `/ir-mitre`, `/ir-containment`.

If one of the short names does not start the ARTEX-IR skill, it collides with a built-in or plugin command of the same name. Rename that skill's folder and its `name:` line to `ir-<name>`.

## 5. Local engine (optional)

```bash
winget install --id Ollama.Ollama -e
ollama pull qwen3:8b
.venv/Scripts/python -m artex_ir local check
.venv/Scripts/python -m artex_ir chat
```

`local check` reports the Ollama version and whether the configured model is installed. To compare models on the synthetic incidents before choosing one:

```bash
.venv/Scripts/python tools/eval_local.py qwen3:8b qwen2.5:7b
```

It runs in a temporary workspace and does not touch your vault.

## 6. Confirm your command reference

The seeded commands were compared with Palo Alto's online documentation, which describes the current pack. Your on-prem XSOAR 6 pack may differ. For each command you use, confirm it in your tenant and record it:

```bash
.venv/Scripts/python -m artex_ir cmdref verify xdr-get-endpoints --pack-version <your pack version>
.venv/Scripts/python -m artex_ir cmdref search --unverified
```

## 7. Try it on synthetic data

```bash
.venv/Scripts/python tests/load_demo.py            # loads INC-SYN-001 into your vault
.venv/Scripts/python tests/load_demo.py --remove   # removes it
```

## Uninstall

Delete the project folder and the `ARTEX-IR` folder in the vault. To remove the local engine: `ollama rm <model>`, then uninstall Ollama from Windows Settings.
