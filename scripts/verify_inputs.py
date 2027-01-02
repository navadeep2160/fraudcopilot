"""Verify the version-controlled inputs used by the reproducible demo."""

from hashlib import file_digest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def verify(root=ROOT):
    manifest = root / "data/MANIFEST.sha256"
    entries = {}
    for line in manifest.read_text().splitlines():
        expected, name = line.split("  ", 1)
        path = (root / name).resolve()
        if not path.is_relative_to(root) or name in entries:
            raise ValueError(f"Invalid manifest path: {name}")
        with path.open("rb") as stream:
            actual = file_digest(stream, "sha256").hexdigest()
        if actual != expected:
            raise ValueError(f"Digest mismatch: {name}")
        entries[name] = actual
    if not entries:
        raise ValueError("Empty input manifest")
    return entries


if __name__ == "__main__":
    print(f"Verified {len(verify())} inputs")
