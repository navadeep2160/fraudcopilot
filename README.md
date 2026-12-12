# Fraud Copilot

Evidence-based investigation of any Android APK, with Indian banking fraud as the main use case. The tool analyses a file statically (it never runs the app), and returns a risk band, the evidence behind it, and the published sources that explain each finding. It never calls an app "safe": a failed step or an unrecovered hidden payload gives "Needs Verification" at best.

A second track, **FraudShield**, checks UPI payment links, QR codes, web addresses and messages.

## What you need

- Windows with WSL2 running Ubuntu 24.04 (or any Ubuntu 24.04), Git, and Python 3.12 with `venv`
  (`sudo apt install python3.12-venv`)
- Internet access for setup
- `demo_pack.zip` (test apps, model and registries; not stored in git). Download it from this repository's **Releases** page, tag `demo-data`.

## Setup (about 10 minutes)

```bash
# 1. Get the code
git clone https://github.com/navadeep2160/fraudcopilot.git fraudcopilot
cd fraudcopilot

# 2. Python environment
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install -e .          # if this fails, run: export PYTHONPATH=src

# 3. Java, jadx and apktool (installs into ~/tools)
bash scripts/setup_tools.sh

# 4. Demo files: download demo_pack.zip from the Releases page into this folder, then
unzip -o demo_pack.zip

# 5. Check everything works
pytest -q                 # expect: 46 passed
python scripts/kb_gaps.py # expect: every finding code covered
```

If `pip` reports a network or DNS error, wait a minute and retry.

## Run the demo

```bash
./scripts/demo.sh
```

It runs eight steps and pauses after each one so you can take a screenshot (press Enter to continue). Steps 6 to 8 analyse APKs and take up to about 45 seconds each. For a text backup of the whole run:

```bash
DEMO_NOPAUSE=1 ./scripts/demo.sh > demo_output.txt 2>&1
```

## Commands

| Task | Command |
| --- | --- |
| Investigate an APK | `python -m fraudcopilot.cli investigate FILE.apk --model-pkl models/deploy_gb.pkl --model GB` |
| Check a QR image, UPI link, web address or message | `python scripts/fraudshield.py "INPUT"` |
| Investigate every APK in a folder | `python scripts/re_sweep.py --dir DIR --model-pkl models/deploy_gb.pkl --model GB` |
| Knowledge-base table | `python scripts/kb_report.py` |
| Findings without a knowledge-base entry | `python scripts/kb_gaps.py` |
| Rebuild the synthetic test files | `python scripts/make_test_droppers.py` and `python scripts/make_test_qrs.py` |
| Register a genuine bank app | `python scripts/add_bank.py --brand NAME APK` |
| Register an official domain | `python scripts/add_org.py --name NAME --domain DOMAIN --source URL` |

Each investigation writes `reports/investigations/<first 12 characters of the SHA-256>/`. Open `report.md` first; `evidence.json` holds every finding with its points and location.

## How an investigation works

1. **Intake:** SHA-256 hash, quarantined copy, valid-ZIP check.
2. **Structure:** manifest, permissions, signing certificate; ZIP tamper check and repaired copy.
3. **Decompile:** jadx (Java) and apktool (smali); only the app's own code is scanned.
4. **Behaviour rules:** 13 chains that fire only when behaviours appear in the same class.
5. **Hidden payloads:** embedded APK or DEX, XOR-hidden APK, encrypted file beside a loader or installer.
6. **ML score:** calibrated gradient boosting trained on LAMDA, capped because it weakens on newer apps.
7. **Knowledge base and identity:** findings linked to MITRE ATT&CK and the reports behind them; 42 published indicators; bank registry.
8. **Fusion and report:** points, band, uncertainty, evidence table.

## Project layout

| Path | Contents |
| --- | --- |
| `src/fraudcopilot/re/` | Investigation flow, behaviour rules, jadx/apktool wrappers, identity check |
| `src/fraudcopilot/apk/` | Intake, manifest features, dropper and tamper checks |
| `src/fraudcopilot/kb.py` | Knowledge-base loading and report references |
| `src/fraudcopilot/shield/` | UPI, QR, URL and message checks |
| `knowledge/` | Sources, explained findings, indicators, ATT&CK techniques (JSON) |
| `scripts/` | Command-line tools and the demo |
| `tests/` | 46 automated tests |
| `data/`, `models/`, `reports/` | Not in git: demo files, model, outputs |

## Rules for changing the code

- Every new detection needs an entry in `knowledge/claims.json` with its sources. A test fails otherwise. Add an honest status (`report-backed`, `technique-defined`, `unsourced`, and so on).
- Run `pytest -q` and `python scripts/kb_gaps.py` before pushing.
- Never commit APKs, `data/`, `models/` or `reports/`.
- Never put real malware in this repository.

## Safety

Analysis is static; the tool never executes an app. Real malware samples may only be handled inside an isolated virtual machine, and only with the guide's approval.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| `jadx not found` or `apktool not found` | Run `bash scripts/setup_tools.sh`, or set `FC_JADX` and `FC_APKTOOL` |
| `No module named fraudcopilot` | `pip install -e .` or `export PYTHONPATH=src` |
| `Permission denied` on a script | `chmod +x scripts/*.sh` |
| An analysis takes minutes | Large apps are slow; jadx stops after 240 seconds. Skip them live. |
| `sweep_kb.log not found` in demo step 3 | Unzip `demo_pack.zip` in the project folder |

## Status and limits

- Tested for false alarms on 81 open-source apps, and with test files we built. **Not yet tested on real malware.**
- Point weights are hand-set, not validated. The rules come from three reports by one vendor, mostly about banking trojans, so other malware families rely more on the ML score.
- The identity check compares the certificate in the file; it does not yet verify the signature.
- FraudShield uses fixed rules, tested on synthetic cases only.

## Sources

MITRE ATT&CK for Mobile (v20.1); CloudSEK reports of 28 Oct, 20 Nov and 3 Dec 2026; LAMDA benchmark (ICLR 2026). Full list with links: `knowledge/sources.json`.
