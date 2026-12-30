#!/usr/bin/env bash
# Run the complete, portable signed-fixture demo. VENV can point to an existing installation.
set -euo pipefail
cd "$(dirname "$0")/.."
export PYTHONPATH=src
py="${VENV:-.venv}/bin/python"
if [[ ! -x "$py" ]]; then echo "Run make setup or set VENV to the project environment." >&2; exit 1; fi
"$py" scripts/verify_inputs.py
"$py" scripts/reproduce.py
"$py" scripts/kb_gaps.py
"$py" - <<'PY'
from pathlib import Path
import json
root = Path("results/generated")
demo = json.loads((root / "demo.json").read_text())
print("Signed demonstration APK:", demo["apk"]["band"], "· readable methods:", demo["apk"]["methods"])
for item in demo["citizen"]:
    print("Citizen demo:", item["id"])
print((root / "results.md").read_text())
PY
