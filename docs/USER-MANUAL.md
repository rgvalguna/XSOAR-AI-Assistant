# ARTEX-IR user manual

For the incident responder using ARTEX-IR day to day.

## The idea in one paragraph

You run commands in Cortex XSOAR. You copy the output. ARTEX-IR sanitizes it on your machine, files it under the incident, has specialist agents analyse it, checks what they claim against the evidence, and tells you what is confirmed, what is not, and the one command to run next. You read and edit the record in Obsidian. ARTEX-IR never touches XSOAR, XDR or any endpoint.

## Two ways to talk to it

| | Claude engine | Local engine |
| --- | --- | --- |
| Start | Open the project in Claude Code | `.venv/Scripts/python -m artex_ir chat` |
| AI | Claude, on your subscription | A 7-8B model on Ollama, on your laptop |
| Data leaves the machine | Sanitized notes go to Anthropic | Nothing |
| Quality | Strong multi-step reasoning | Draft quality: extracts and summarises, overstates and miscorrelates more |
| Use for | Normal work | Material not approved for cloud processing, or offline work |

Both write to the same record through the same validation, and every note shows which engine wrote it. You can triage locally and continue in Claude Code, or the other way round.

## Golden rules

1. **Copy, do not paste.** Leave XSOAR output on the clipboard and type the command. Text pasted into the Claude Code chat has already been sent unsanitized.
2. **Tokens, not names.** `HOST-001`, `USER-001`, `IP-INT-001` stand for real values. They mean different things in different incidents. Substitute the real value when you run a recommended command.
3. **Check the sanitized note** the first few times and whenever evidence has a new shape. If a real name shows through, add it to `sanitize.extra_terms` or `known_*` in the config and re-ingest.
4. **You decide.** Isolation, quarantine, deletion, account changes and closure are your decisions. ARTEX-IR records them; it cannot make or execute them.
5. **Local-engine output is a draft.** Read it before relying on it.

## A full investigation

### 1. Open the incident

In XSOAR, copy the incident summary. Then:

```
/new INC-48213 Suspicious PowerShell from Office document
```

Keep hostnames and user names out of the title.

### 2. Triage

Run the first command in the War Room, for example `!xdr-get-incident-extra-data incident_id=48213`. Copy the output.

```
/triage
```

You get: classification, severity (often a range at this stage) and confidence; confirmed, suspected and unknown findings with evidence ids; and one next command with its purpose and what each result would mean.

### 3. Investigate in a loop

Run the recommended command in XSOAR, copy the output, then:

```
/analyze
```

The orchestrator ingests the output, runs only the agents that are due, records validated findings, revises the assessment and proposes the next command. Repeat.

Useful at any point:

| Command | Use |
| --- | --- |
| `/interpret` | You have DBot / reputation output and want it read carefully |
| `/ir-endpoint` | Endpoint record: what agent status, isolation and policy do and do not show |
| `/ir-malware` | Explain a process chain or command line |
| `/ir-ioc` | Review indicators; were they seen in earlier incidents |
| `/ir-mitre` | ATT&CK mapping of observed behaviour |
| `/timeline` | Chronology and its gaps |
| `/gaps` | What is missing, unsupported or contradictory |
| `/risk` | Re-score severity and impact |
| `/next` | Only the next command |
| `/history` | What has been done; audit trail and evidence integrity |
| `/switch <ID>` | Work on another incident |

Plain language works too: "what are we missing?", "is this host okay?".

Other inputs:

- **A file** (JSON, CSV, TXT export): save it to `restricted\inbox\` and say "ingest export.csv from the inbox".
- **A screenshot**: "register screenshot C:\path\alert.png" and describe what it shows. The image is stored with its hash; no AI views it, because an image cannot be sanitized. Your description is what gets analysed.
- **Previous findings or notes**: type them as an analyst note, or ingest the text.

### 4. Contain

```
/ir-containment
```

You get options, each tied to the finding that justifies it, with its cost and what it does not solve. Say which you approve. Your approval is recorded as a Decision, and only then can the command be marked as run. You run it in XSOAR yourself, then bring back the verification output with `/analyze`.

### 5. Report

| Command | Output |
| --- | --- |
| `/report rapid` | Rapid Incident Assessment |
| `/report assessment` | Standard Incident Assessment (all 19 fields) |
| `/spotreport` | Spot Report: Case ID, Classification, WHAT, WHERE, WHEN, WHO, WHY, HOW, Technical Findings, Action Taken, Current Status, Assessment, Recommendations |
| `/report technical md,pdf` | Detailed Technical Incident Report |
| `/brief` | Leadership Briefing (or `/brief executive`) |
| `/report warroom` | War Room entry to paste into XSOAR |
| `/closure` | Closure checklist, then the Incident Closure Report |

Formats: `md`, `txt`, `json`, `docx`, `pdf`. Markdown reports become notes in the incident's `Reports` folder; other formats go to `Reports/Exports`.

Reports use tokens. Ask for a copy "with real names" to get one written to `restricted\<ID>\reports\`, which only you open. Always do this for a War Room entry.

A field the evidence does not establish prints as **Under Investigation** (or **Unknown** once the incident is closed). That is deliberate. Supply the value yourself if you know it.

A report is refused if its text mentions an indicator, command, technique or record id that is not in the record. Fix the text or the record.

### 6. Close

```
/closure
```

The checklist covers: an assessment exists, severity is set, no open gaps (or each one explicitly accepted by you), no pending commands, a timeline, at least one confirmed finding or your recorded disposition (for a false positive), a containment decision for high or critical severity, and consistent records. A passing checklist means the record is complete. Whether the incident is resolved is your call, recorded as a closure decision.

## Reading a finding

| Status | Meaning |
| --- | --- |
| confirmed | An evidence note directly shows it; the note is cited and quoted |
| suspected | Evidence points that way but does not establish it |
| assumption | Reasoning or general knowledge, not this incident's evidence |
| missing | Evidence that should exist and has not been collected |
| unknown | A question the available evidence cannot answer |

Things ARTEX-IR will not conclude, by design:

- that a host is compromised, clean, protected or safe from agent status, policy or isolation state
- that a file is malware from a reputation score alone
- that an attack was stopped because one alert says "Prevented"
- that incident severity equals the product's alert severity

## The local chat

```
.venv/Scripts/python -m artex_ir chat
```

Same commands, typed at the `artex-ir>` prompt, plus `/ingest` (clipboard) or `/ingest --inbox file`, `/status`, `/list`, and `/decide <kind> <your decision in words>` to record a decision. Anything else is a question answered from the active incident's record; references it cannot find in the record are flagged.

Expect about one to two minutes per `/triage` or `/analyze` on this laptop.

What the local engine is restricted from doing, in code:

- recording a finding whose quote is not in the evidence, or that mentions an indicator not in the record
- restating as fact a verdict taken from evidence that contains embedded instructions
- recommending a command outside the reference, or any state-changing command
- mapping an ATT&CK technique the detecting product did not report for that evidence
- marking attack vector or scope as confirmed
- wording the WHEN, WHERE, WHO, WHY, HOW, Action Taken or Current Status of a Spot Report

What it can still get wrong: reading "an alert named X fired" as "X happened", misreading a field, weak or generic summaries. Review its findings in Obsidian and correct statuses there or with `/analyze` in Claude Code.

## Obsidian

Open `ARTEX-IR/Home`: open incidents, agent activity, pending commands, open gaps, indicators seen in several incidents, unverified commands.

Each incident's hub note links everything. `<ID> Attack Flow` is a canvas of entities, evidence, findings, techniques and indicators. The graph view shows incidents joined by shared indicators and techniques.

You may edit notes. Write under `## Analyst notes`; change a finding's `status` property if you disagree; edit timeline rows in place. The block between the `%% artex-ir:auto-start %%` markers on a hub note is regenerated. After manual edits run `.venv/Scripts/python -m artex_ir lint`.

## Housekeeping

| Task | Command |
| --- | --- |
| Check nothing was altered | `python -m artex_ir verify <ID>` |
| See who wrote what | `python -m artex_ir audit show <ID>` |
| Raw evidence past retention | `python -m artex_ir retention` |
| Delete raw copies of a closed incident | `python -m artex_ir purge <ID> --raw --confirm` |
| Mark a command as confirmed in your tenant | `python -m artex_ir cmdref verify <name> --pack-version <x>` |
| Add a command you use | `python -m artex_ir cmdref add <name> --integration "..." --purpose "..." --arguments a,b` |

Prefix each with `.venv/Scripts/`.

## When something looks wrong

| Symptom | What to do |
| --- | --- |
| A real hostname or name in a note | Add it to the config, delete that evidence note and its raw file, ingest again |
| "Sanitizer self-check failed" | Nothing was written. Note the shape of the evidence; the pattern needs fixing |
| "not in the approved command reference" | Confirm the command in your tenant, then `cmdref add` |
| "quote(s) do not appear verbatim" | The claim is not in the evidence as stated. Drop or downgrade it |
| "Report not generated: validation found errors" | Run `validate <ID>`; fix the record or the wording |
| Evidence integrity `MISMATCH` or a broken audit chain | Treat as a tampering question; do not rely on that evidence until explained |
| A slash command does something else | It collides with another command of the same name; see the install guide |
| Local chat cannot reach Ollama | Start the Ollama app, then `python -m artex_ir local check` |
