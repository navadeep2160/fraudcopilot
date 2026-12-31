"""Record installed Python packages and compare exact versions with PyPI advisories."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from importlib import metadata
import json
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen


def check(item):
    name, version = item
    entry = {
        "type": "library",
        "name": name,
        "version": version,
        "purl": f"pkg:pypi/{name.lower()}@{version}",
    }
    try:
        with urlopen(
            f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json",
            timeout=12,
        ) as r:
            record = json.load(r)
        active = [v["id"] for v in record["vulnerabilities"] if not v.get("withdrawn")]
        return entry, {
            "name": name,
            "version": version,
            "status": "checked",
            "advisories": active,
        }
    except (ValueError, OSError, KeyError) as e:
        return entry, {
            "name": name,
            "version": version,
            "status": "unknown",
            "error": type(e).__name__,
        }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    out = p.parse_args().directory
    out.mkdir(parents=True, exist_ok=True)
    packages = sorted(
        {(d.metadata["Name"], d.version) for d in metadata.distributions()}
    )
    with ThreadPoolExecutor(max_workers=8) as pool:
        components, checks = zip(*pool.map(check, packages))
    (out / "sbom.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "version": 1,
                "components": components,
            },
            indent=2,
        )
        + "\n"
    )
    (out / "python-advisories.json").write_text(json.dumps(checks, indent=2) + "\n")
