"""Verify scenario and saved-report claim references against the current KB."""
import json
from pathlib import Path


def check(root):
    knowledge = root / "knowledge"
    known = json.loads((knowledge / "claims.json").read_text())
    scenarios = json.loads((knowledge / "scenarios.json").read_text())
    used = {row["claim"] for row in scenarios}
    for path in sorted((root / "reports/investigations").glob("*/evidence.json")):
        for row in json.loads(path.read_text()):
            used.update(k.strip() for k in (row.get("supports") or "").split(",") if k.strip())
    return used, used - known.keys()


if __name__ == "__main__":
    used, missing = check(Path(__file__).resolve().parents[1])
    print(f"{len(used) - len(missing)} of {len(used)} scenario or saved-report claim keys covered")
    for key in sorted(missing):
        print("Missing", key)
    raise SystemExit(bool(missing))
