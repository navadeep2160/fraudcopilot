"""Compare reviewed public sources with fresh snapshots. Only checked-in URLs can be requested."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def sources():
    rbi = json.loads((ROOT / "knowledge/rbi_sources.json").read_text())
    registry = json.loads((ROOT / "knowledge/official_india.json").read_text())
    urls = {v["source"]: None for v in registry["organisations"].values()}
    urls.update({r["url"]: r["sha256"] for r in rbi.values()})
    return urls


def audit(url, expected, folder):
    hosts = {urllib.parse.urlsplit(u).hostname.removeprefix("www.") for u in sources()}

    class OfficialRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            addr = urllib.parse.urlsplit(newurl)
            if (
                addr.scheme != "https"
                or (addr.hostname or "").removeprefix("www.") not in hosts
                or addr.username
            ):
                raise ValueError("Unregistered redirect destination")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    out = {
        "url": url,
        "reviewed_sha256": expected,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    try:
        opener = urllib.request.build_opener(OfficialRedirect())
        with opener.open(
            urllib.request.Request(
                url, headers={"User-Agent": "FraudCopilot-source-review/2"}
            ),
            timeout=20,
        ) as src:
            data = src.read(4_000_001)
            if not 1000 <= len(data) <= 4_000_000 or src.status != 200:
                raise ValueError("Unexpected document size or status")
        digest = hashlib.sha256(data).hexdigest()
        out.update(
            sha256=digest,
            status="observation only"
            if expected is None
            else "unchanged"
            if expected == digest
            else "review change",
        )
        if folder:
            (folder / (digest + ".html")).write_bytes(data)
    except (OSError, ValueError) as ex:
        out.update(status="unavailable", error=type(ex).__name__)
    return out


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", required=True, type=Path)
    p.add_argument("--snapshot-dir", type=Path)
    args = p.parse_args()
    if args.snapshot_dir:
        args.snapshot_dir.mkdir(exist_ok=True, parents=True)
    with ThreadPoolExecutor(max_workers=5) as pool:
        records = list(
            pool.map(lambda pair: audit(*pair, args.snapshot_dir), sources().items())
        )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(records, indent=2) + "\n")
    raise SystemExit(
        int(any(r["status"] in {"unavailable", "review change"} for r in records))
    )
