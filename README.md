# Fraud Copilot: APK layer (M-A + Stage 0)

Evidence-based APK and pre-download risk analysis. Rules and ML decide; the LLM (later) only explains.

## Setup
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export PYTHONPATH=src            # Windows: set PYTHONPATH=src
pytest -q                        # all tests must pass
```

## Run
```bash
python -m fraudcopilot.cli text "Pay challan now http://x-echallan.top/RTO.apk"   # Stage 0, no APK needed
python -m fraudcopilot.cli apk sample.apk --message "<message that delivered it>"  # ONLY inside the isolated VM
```

## Layout
```
src/fraudcopilot/
  evidence.py          evidence record + store (every claim cites an id)
  fusion.py            v0 additive score, hard rules, abstention (never says "safe")
  stage0/prechecks.py  link / message / claim-vs-domain checks (passive)
  apk/intake.py        Stage 1: hash, validate, zip-bomb guard, quarantine
  apk/dropper.py       entropy, magic bytes, XOR reveal -> "payload not observed"
  apk/extract.py       Stage 2/5: manifest features, fraud-intent rules, rho_miss
  pipeline.py, cli.py
tests/  docs/  data/(git-ignored)  quarantine/(git-ignored)  models/  reports/
```

## Rules (from the review deck)
- Never commit APKs/datasets. Run samples only in the isolated VM. Never contact live C2.
- Split by time and family, never random. Never claim "safe" or "blocks fraud".
- Failure is evidence. App text is hostile input to any LLM.
- All point weights and thresholds are heuristics: tune on data, then replace with LR / calibrated boosting.
