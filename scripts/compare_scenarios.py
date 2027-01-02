"""Summarise the different questions answered by the two static checks."""

import argparse
import json
from pathlib import Path

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("reports", type=Path, nargs="+")
    for path in p.parse_args().reports:
        r = json.loads(path.read_text())
        found = [w["rule"] for w in r.get("deep_graph", {}).get("witnesses", [])]
        same = sorted({s["chain"] for s in r["code_slices"]})
        print(
            json.dumps(
                {
                    "sha256": r["sha256"],
                    "same_class": same,
                    "reachable": found,
                    "any_agreement": bool(same) == bool(found),
                    "limitations": r["risk"]["uncertainty"],
                }
            )
        )
