"""Keep lexical features and salted-free stable domain IDs, with no active links."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit
from publicsuffix2 import get_sld
from fraudcopilot.shield.learned import url_features


def prepare(source, target):
    unique = {}
    for _, url, label in json.loads(source.read_text()):
        if url in unique and unique[url] != label:
            raise ValueError("URL has conflicting labels")
        unique[url] = label
    h = lambda s: hashlib.sha256(s.encode()).hexdigest()
    records = []
    for u, label in unique.items():
        parsed = urlsplit(u)
        domain = get_sld(parsed.hostname, strict=True) or parsed.hostname
        records.append(
            {
                "features": url_features(u),
                "label": int(label),
                "domain_id": h(domain),
                "stratum": "root" if parsed.path in ("", "/") else "deep",
                "id": h(u),
            }
        )
    target.write_text(json.dumps(records, sort_keys=True, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("source", type=Path)
    p.add_argument("target", type=Path)
    args = p.parse_args()
    prepare(args.source, args.target)
