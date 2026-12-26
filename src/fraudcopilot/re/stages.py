"""Inspect explicitly readable packaged stages with one aggregate budget."""

import hashlib
import io
from pathlib import Path
import tempfile
import zipfile
from ..apk.dexrefs import parse_dex
from ..evidence import EvidenceStore


def inspect(
    path, store, max_depth=3, max_count=12, max_bytes=32 * 1024 * 1024, scorer=None
):
    nodes = []
    read_total = 0
    seen = set()

    def gap(where, why):
        store.add(
            "static", "failure", why, location=where, supports="payload_not_observed"
        )

    def visit(archive, parent, depth, prefix):
        nonlocal read_total
        infos = archive.infolist()
        if len(infos) > 20000 or sum(i.file_size for i in infos) > 1024**3:
            gap(prefix, "Archive exceeds inspection limits")
            return
        for i in infos:
            name = i.filename
            loc = prefix + "!/" + name
            if i.is_dir() or (
                "/" not in name and name.startswith("classes") and name.endswith(".dex")
            ):
                continue
            if not (
                name.startswith(("assets/", "res/raw/"))
                or name.endswith((".apk", ".dex"))
            ):
                continue
            if i.flag_bits & 1 or name.lower().endswith(
                (".enc", ".opaque", ".encrypted")
            ):
                gap(loc, "Opaque entry remains unobserved")
                continue
            if i.file_size > max_bytes - read_total or i.file_size > 200 * max(
                1, i.compress_size
            ):
                gap(loc, "Aggregate size or expansion budget exceeded")
                return
            with archive.open(i) as stream:
                head = stream.read(4)
                read_total += len(head)
                if not (head.startswith(b"PK\x03\x04") or head == b"dex\n"):
                    if name.endswith((".apk", ".dex")):
                        gap(loc, "Declared executable could not be read")
                    continue
                if depth > max_depth or len(nodes) >= max_count:
                    gap(loc, "Stage depth or count exceeded")
                    return
                body = stream.read(max_bytes - read_total + 1)
                read_total += len(body)
                if read_total > max_bytes:
                    gap(loc, "Total byte budget exceeded")
                    return
                raw = head + body
            digest = hashlib.sha256(raw).hexdigest()
            kind = "dex" if head == b"dex\n" else "apk"
            if kind == "apk":
                with zipfile.ZipFile(io.BytesIO(raw)) as sub:
                    if "AndroidManifest.xml" not in sub.namelist():
                        continue
            node = {
                "sha256": digest,
                "parent": parent,
                "kind": kind,
                "location": loc,
                "depth": depth,
            }
            nodes.append(node)
            if digest in seen:
                node["seen_previously"] = True
                continue
            seen.add(digest)
            if kind == "dex":
                _, refs = parse_dex(raw)
                node["method_reference_count"] = len(refs)
                continue
            from ..pipeline import run_apk_stages
            from .callgraph import apply

            with tempfile.TemporaryDirectory() as tmp:
                child = Path(tmp) / "child.apk"
                child.write_bytes(raw)
                child_store = EvidenceStore()
                intake, features = run_apk_stages(
                    child_store, str(child), str(Path(tmp) / "q"), scorer=scorer
                )
                if intake.ok:
                    node["graph_witnesses"] = apply(
                        intake.quarantine_path, child_store
                    )["witnesses"]
                node["features"] = features
                node["evidence"] = child_store.to_list()
                for e in child_store.all():
                    store.add(
                        e.source,
                        e.type,
                        e.value,
                        location=loc + "#" + e.location,
                        stage=digest,
                        supports=e.supports,
                        points=e.points,
                        confidence=e.confidence,
                        note=e.note,
                    )
                if intake.ok:
                    with zipfile.ZipFile(io.BytesIO(raw)) as sub:
                        visit(sub, digest, depth + 1, loc)

    root = Path(path)
    digest = hashlib.sha256(root.read_bytes()).hexdigest()
    try:
        with zipfile.ZipFile(root) as archive:
            visit(archive, digest, 1, "APK")
    except (
        OSError,
        ValueError,
        RuntimeError,
        IndexError,
        zipfile.BadZipFile,
        NotImplementedError,
        __import__("struct").error,
    ) as exc:
        gap("APK", "Stage inspection incomplete: " + type(exc).__name__)
    return {"root": digest, "children": nodes, "inspected_bytes": read_total}
