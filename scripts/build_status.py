"""Derive build status from pytest JUnit and pinned training receipts."""

import json
from xml.etree import ElementTree
from verify_inputs import ROOT, verify


def status(xml, output):
    root = ElementTree.parse(xml).getroot()
    cases = list(root.iter("testcase"))
    skipped = sum(c.find("skipped") is not None for c in cases)
    failed = sum(
        any(c.find(t) is not None for t in ("failure", "error")) for c in cases
    )
    day = root.find("testsuite").attrib.get("timestamp", "unknown")[:10]
    models = json.loads((ROOT / "data/demo/reference_registry.json").read_text())
    models["offer"] = json.loads((ROOT / "data/demo/offer_reference.json").read_text())
    text = [
        "# Verified build status",
        "",
        f"Test run recorded on {day}. Passed {len(cases) - skipped - failed}, skipped {skipped}, failed {failed}.",
        "",
        "## Trained historical reference models",
        "",
        "| Model | Training records | Data SHA-256 | Model SHA-256 |",
        "|---|---:|---|---|",
    ]
    for name, entry in sorted(models.items()):
        text.append(
            f"| {name} | {entry['training_examples']} | `{entry['data_sha256']}` | `{entry['model_sha256']}` |"
        )
    text += ["", "## Reproduction inputs", ""]
    text.extend(f"- `{name}` · `{h}`" for name, h in sorted(verify().items()))
    text += [
        "",
        "Independent fraud performance is **NOT YET MEASURED**. Workspace CPU model responses and rejected citations appear in [the live release guide](docs/PC_RUNBOOK.md).",
    ]
    output.write_text("\n".join(text) + "\n")


if __name__ == "__main__":
    status(ROOT / "results/test.xml", ROOT / "STATUS.md")
