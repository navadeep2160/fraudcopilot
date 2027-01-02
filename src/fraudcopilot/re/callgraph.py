"""Bounded static call witnesses. A structural match is a review lead."""

from collections import deque
import json
from pathlib import Path
import subprocess
import sys
from .. import kb

MAX_METHODS = 1200
MAX_SITES = 32000


def method_id(method):
    return method.class_name + "->" + method.name + method.descriptor.replace(" ", "")


def read_graph(path):
    from androguard.misc import AnalyzeAPK
    from loguru import logger

    logger.remove()
    _, dex_files, analysis = AnalyzeAPK(str(path))
    from androguard.decompiler.decompiler import DecompilerDAD

    dad = DecompilerDAD(dex_files[0], analysis) if dex_files else None
    graph = {}
    sites = 0
    for item in analysis.get_methods():
        if item.is_external():
            continue
        if len(graph) >= MAX_METHODS:
            raise ValueError("Method budget exceeded")
        method = item.get_method()
        node = method_id(method)
        calls = sorted(
            (
                {"target": method_id(target.get_method()), "offset": int(offset)}
                for _, target, offset in item.get_xref_to()
            ),
            key=lambda c: (c["offset"], c["target"]),
        )
        sites += len(calls)
        if sites > MAX_SITES:
            raise ValueError("Call-site budget exceeded")
        instructions = []
        offset = 0
        important = {c["offset"] for c in calls}
        for ins in method.get_instructions():
            if len(instructions) < 16 or (
                offset in important and len(instructions) < 64
            ):
                instructions.append(
                    {
                        "offset": offset,
                        "operation": ins.get_name(),
                        "operands": ins.get_output()[:280],
                    }
                )
            offset += ins.get_length()
        blocks = []
        for block in item.get_basic_blocks().gets():
            if len(blocks) >= 64:
                break
            blocks.append(
                {
                    "start": block.start,
                    "end": block.end,
                    "successors": sorted(c[2].start for c in block.childs),
                }
            )
        graph[node] = {
            "calls": calls,
            "instructions": instructions,
            "cfg": blocks,
            "byte_length": offset,
        }
        graph[node]["ast_status"] = "outside small-method budget"
        if dad and len(graph) <= 8 and 0 < offset <= 200:
            try:
                ast = dad.get_ast_method(method)
                if len(json.dumps(ast)) <= 5000:
                    graph[node]["ast"] = ast
                    graph[node]["ast_status"] = "available"
            except Exception:
                graph[node]["ast_status"] = "reconstruction unavailable"
    return graph


def isolated_graph(path):
    with __import__("tempfile").TemporaryDirectory() as tmp:
        target = Path(tmp) / "graph.json"
        subprocess.run(
            [sys.executable, "-m", __name__, str(path), str(target)],
            timeout=60,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if target.stat().st_size > 24 * 1024 * 1024:
            raise ValueError("Graph output too large")
        return json.loads(target.read_text())


def witness(graph, left, right, k=3):
    visited_states = 0
    for root, body in sorted(graph.items()):
        starts = [x for x in body["calls"] if x["target"].split("(")[0] in left]
        if "@literal:stratum" in left:
            starts.extend({"target": "@literal:stratum", "offset": ins["offset"]}
                          for ins in body.get("instructions", [])
                          if ins["operation"].startswith("const-string")
                          and any(p in ins["operands"].lower() for p in ("stratum+tcp://", "stratum+ssl://")))
        for first in starts:
            queue = deque([(root, [], first["offset"])])
            visited = {root}
            while queue:
                node, edges, minimum = queue.popleft()
                visited_states += 1
                if visited_states > 100000:
                    raise ValueError("Path search budget exceeded")
                for site in graph[node]["calls"]:
                    if site["offset"] <= minimum:
                        continue
                    step = {"from": node, **site}
                    target = site["target"]
                    if target.split("(")[0] in right:
                        return [{"from": root, **first}, *edges, step]
                    if len(edges) < k and target in graph and target not in visited:
                        visited.add(target)
                        queue.append((target, edges + [step], -1))
    return None


def apply(path, store):
    try:
        graph = isolated_graph(path)
        if not graph:
            raise ValueError("No readable methods")
        rules = json.loads((kb.kb_dir() / "scenarios.json").read_text())
        findings = []
        for rule in rules:
            route = witness(
                graph, set(rule["first"]), set(rule["second"]), rule["max_hops"]
            )
            if route:
                site = route[0]
                e = store.add(
                    "static",
                    "scenario",
                    rule["title"],
                    location=f"{site['from']}@{site['offset']}",
                    supports=rule["claim"],
                    note="Static call witness; control dependence and runtime execution unconfirmed.",
                )
                findings.append(
                    {"rule": rule["id"], "evidence_id": e.id, "path": route}
                )
        return {"methods": graph, "witnesses": findings}
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        store.add(
            "static",
            "failure",
            "Call graph unavailable: " + type(exc).__name__,
            location="DEX graph",
        )
        return {"methods": {}, "witnesses": []}


if __name__ == "__main__":
    Path(sys.argv[2]).write_text(
        json.dumps(read_graph(Path(sys.argv[1])), sort_keys=True)
    )
