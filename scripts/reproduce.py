"""Run the local demonstration from immutable inputs and emit stable JSON."""
import json
from pathlib import Path

from verify_inputs import ROOT, verify
from fraudcopilot.shield import upi, urlcheck, message


def reproduce(out):
    hashes = verify()
    checks = {"upi": upi.explain, "url": urlcheck.check, "message": message.check}
    cases = json.loads((ROOT / "data/demo/cases.json").read_text())
    results = [{"id": c["id"], "result": checks[c["kind"]](c["value"])} for c in cases]
    out.mkdir(parents=True, exist_ok=True)
    (out / "demo.json").write_text(json.dumps({"inputs": hashes, "cases": results}, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    reproduce(Path("results/generated"))
