"""Compare archived RBI notice bytes and visible text to a pinned recheck."""

import argparse
from difflib import SequenceMatcher
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
from zipfile import ZipFile


class Visible(HTMLParser):
    def __init__(self):
        super().__init__()
        self.hidden = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.hidden += 1

    def handle_endtag(self, tag):
        if tag in {"script", "style"}:
            self.hidden = max(0, self.hidden - 1)

    def handle_data(self, text):
        if not self.hidden:
            self.parts.append(text)


def words(data):
    view = Visible()
    view.feed(data.decode("utf-8-sig"))
    return " ".join(view.parts).split()


def compare(archive, snapshots, recheck):
    registry = json.loads(Path("knowledge/rbi_sources.json").read_text())
    rows = {r["url"]: r for r in json.loads(recheck.read_text())}
    summary = {}
    with ZipFile(archive) as z:
        for name, src in registry.items():
            row = rows[src["url"]]
            before = z.read(src["file"])
            after = (snapshots / (row["sha256"] + ".html")).read_bytes()
            if any(
                hashlib.sha256(blob).hexdigest() != expected
                for blob, expected in ((before, src["sha256"]), (after, row["sha256"]))
            ):
                raise ValueError(f"Digest mismatch for {name}")
            a, b = words(before), words(after)
            changes = [
                {"before": " ".join(a[i:j]), "after": " ".join(b[k:l])}
                for op, i, j, k, l in SequenceMatcher(
                    None, a, b, autojunk=False
                ).get_opcodes()
                if op != "equal"
            ]
            summary[name] = {
                "source": src["url"],
                "checked": row["checked_at"],
                "original_sha256": src["sha256"],
                "recheck_sha256": row["sha256"],
                "visible_text_changes": changes,
            }
    return summary


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "snapshots", "recheck", "out"):
        p.add_argument(name, type=Path)
    a = p.parse_args()
    a.out.write_text(
        json.dumps(compare(a.archive, a.snapshots, a.recheck), indent=2) + "\n"
    )
