"""Static APK inspection through a disposable, diskless Linux guest."""

import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
from ..evidence import EvidenceStore
from ..fusion import fuse
from ..features import definitions, spec_hash

INIT = b"""#!/bin/busybox sh
B=/bin/busybox
$B mount -t sysfs sys /sys || exit 1
interfaces=$($B ls /sys/class/net | $B tr '\\n' ',')
if [ "$interfaces" = "lo," ]; then
  for applet in timeout nslookup wget ping; do
    $B --list | $B grep -qx "$applet" || exit 1
  done
  set -- $($B sha256sum /input.apk)
  # An isolated guest must fail all three harmless reserved-address probes.
  $B timeout 2 $B nslookup example.invalid 192.0.2.1 >/dev/null 2>&1 && exit 1
  $B timeout 2 $B wget -q -O /dev/null http://192.0.2.1/ && exit 1
  $B ping -c 1 -W 1 192.0.2.1 >/dev/null 2>&1 && exit 1
  echo FC_EGRESS_BLOCKED
  echo "FC_ID $1 $interfaces"
  /inspect
fi
$B poweroff -f
"""


def cpio(entries):
    out = bytearray()
    for i, (name, mode, data) in enumerate([*entries, ("TRAILER!!!", 0, b"")], 1):
        major, minor = (5, 1) if name == "dev/console" else (0, 0)
        fields = (i, mode, 0, 0, 1, 0, len(data), 0, 0, major, minor, len(name) + 1, 0)
        out.extend(
            ("070701" + "".join(f"{v:08x}" for v in fields) + name + "\0").encode()
        )
        out.extend(b"\0" * (-len(out) % 4))
        out.extend(data)
        out.extend(b"\0" * (-len(out) % 4))
    return gzip.compress(bytes(out), compresslevel=1, mtime=0)


def checked_result(serial, expected, n):
    ids = re.findall(r"^FC_ID ([a-f0-9]{64}) (lo,)\s*$", serial, re.M)
    result = re.findall(r"^FC_RESULT (\{[^\r\n]{1,2048}\})\s*$", serial, re.M)
    if (
        ids != [(expected, "lo,")]
        or len(result) != 1
        or "FC_EGRESS_BLOCKED" not in serial.split()
    ):
        raise ValueError(
            "Guest did not confirm digest, isolation and complete extraction"
        )
    r = json.loads(result[0])
    if (
        set(r) != {"features", "dex", "methods", "entries"}
        or not isinstance(r["features"], list)
        or len(r["features"]) != n
    ):
        raise ValueError("Malformed guest export")
    if any(type(v) is not int or v not in (0, 1) for v in r["features"]):
        raise ValueError("Invalid binary features")
    if any(
        type(r[k]) is not int or not 0 <= r[k] <= maximum
        for k, maximum in (("entries", 4096), ("dex", 4096), ("methods", 270000000))
    ):
        raise ValueError("Invalid guest counts")
    sites = []
    lines = [
        line[8:].strip() for line in serial.splitlines() if line.startswith("FC_SITE ")
    ]
    if len(lines) > 24:
        raise ValueError("Guest exceeded the code excerpt budget")
    for line in lines:
        if len(line) > 2048:
            raise ValueError("Oversize guest site")
        site = json.loads(line)
        if set(site) - {"registers"} != {"dex", "method", "offset", "size", "operation", "target"}:
            raise ValueError("Invalid code excerpt")
        if any(
            type(site[k]) is not int
            for k in ("dex", "method", "offset", "size", "operation")
        ):
            raise ValueError("Invalid site coordinates")
        if not (
            0 <= site["dex"] < r["dex"]
            and 0 <= site["method"] < 65536
            and 0 <= site["offset"] <= site["size"] - 6 <= 32 * 1024 * 1024
            and site["offset"] % 2 == 0
            and site["operation"] in (*range(0x6E, 0x73), *range(0x74, 0x79))
        ):
            raise ValueError("Code excerpt outside method")
        if (
            not isinstance(site["target"], str)
            or len(site["target"]) > 128
            or not re.fullmatch(r"L[A-Za-z0-9_$/]+;->[A-Za-z0-9_$<>]+", site["target"])
        ):
            raise ValueError("Invalid target identifier")
        if "registers" in site:
            regs = site["registers"]
            maximum = 255 if site["operation"] >= 0x74 else 5
            if not isinstance(regs, list) or len(regs) > maximum or any(type(v) is not int or not 0 <= v < 65536 for v in regs):
                raise ValueError("Invalid DEX invoke arguments")
        sites.append(site)
    flows = {}
    sizes = {(s["dex"], s["method"]): s["size"] for s in sites}
    for line in serial.splitlines():
        if not line.startswith("FC_FLOW "):
            continue
        if len(line) > 2048:
            raise ValueError("Oversize guest flow")
        flow = json.loads(line[8:])
        if set(flow) != {"dex", "method", "nodes"} or any(type(flow[k]) is not int for k in ("dex", "method")):
            raise ValueError("Invalid flow header")
        key = (flow["dex"], flow["method"])
        nodes = flow["nodes"]
        if key not in sizes or key in flows or not isinstance(nodes, list) or not 0 < len(nodes) <= 64:
            raise ValueError("Unbound guest flow")
        if any(not isinstance(n, list) or not 1 <= len(n) <= 3 or
               any(type(v) is not int or v % 2 or not 0 <= v < sizes[key] for v in n) for n in nodes):
            raise ValueError("Invalid control-flow coordinates")
        starts = [n[0] for n in nodes]
        if starts[0] != 0 or starts != sorted(set(starts)) or any(v not in starts for n in nodes for v in n[1:]):
            raise ValueError("Invalid control-flow edge")
        flows[key] = [{"offset": n[0], "successors": n[1:]} for n in nodes]
    r["flows"] = flows
    r["sites"] = sites
    return r


def inspect(raw, expected):
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("Upload exceeds guest budget")
    conf = {
        name: Path(os.environ["FC_VM_" + name])
        for name in ("KERNEL", "BUSYBOX", "INSPECTOR")
    }
    spec = Path(__file__).resolve().parents[1] / "features/spec_v1.json"
    entries = [(d, 0o040755, b"") for d in ("bin", "dev", "sys")]
    entries.extend(
        [
            ("dev/console", 0o020600, b""),
            ("bin/busybox", 0o100755, conf["BUSYBOX"].read_bytes()),
            ("init", 0o100755, INIT),
            ("inspect", 0o100755, conf["INSPECTOR"].read_bytes()),
            ("spec.json", 0o100400, spec.read_bytes()),
            ("input.apk", 0o100400, raw),
        ]
    )
    with tempfile.TemporaryDirectory() as tmp:
        rd = Path(tmp) / "input.gz"
        rd.write_bytes(cpio(entries))
        cmd = [
            os.getenv("FC_VM_QEMU", "qemu-system-x86_64"),
            "-accel",
            "tcg",
            "-m",
            "384",
            "-smp",
            "1",
            "-nodefaults",
            "-nic",
            "none",
            "-display",
            "none",
            "-monitor",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-kernel",
            str(conf["KERNEL"]),
            "-initrd",
            str(rd),
            "-append",
            "console=ttyS0 rdinit=/init panic=1 quiet",
        ]
        for env, flag in (("FC_VM_BIOS", "-bios"), ("FC_VM_FIRMWARE", "-L")):
            if os.getenv(env):
                cmd.extend([flag, os.environ[env]])
        with tempfile.TemporaryFile() as log:
            # The parent service is threaded. Run the limits in a fresh process before exec.
            import sys

            wrapper = "import os,resource,sys;resource.setrlimit(resource.RLIMIT_FSIZE,(262144,262144));os.execvp(sys.argv[1],sys.argv[1:])"
            timeout = int(os.getenv("FC_VM_TIMEOUT_SECONDS", "120"))
            if not 1 <= timeout <= 120:
                raise ValueError("VM timeout must be between 1 and 120 seconds")
            subprocess.run(
                [sys.executable, "-c", wrapper, *cmd],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=log,
                timeout=timeout,
                check=True,
            )
            log.seek(0)
            return checked_result(
                log.read(256 * 1024).decode("ascii", "replace"),
                expected,
                len(definitions()),
            )


def assess_apk(raw):
    digest = hashlib.sha256(raw).hexdigest()
    store = EvidenceStore()
    out: dict = {
        "kind": "apk",
        "sha256": digest,
        "isolation": "diskless Linux guest",
        "model": None,
    }
    from .. import kb

    for indicator in kb.indicators():
        if (
            indicator.get("type") == "sha256"
            and indicator.get("value", "").lower() == digest
        ):
            source = kb.sources().get(indicator["source"], {})
            store.add(
                "ti",
                "observation",
                "Exact APK SHA-256 listed in " + indicator["source"],
                location=source.get("url") or "published indicator",
                points=90,
                supports="known_bad_hash_or_domain",
                note=indicator.get("context", ""),
            )
    try:
        r = inspect(raw, digest)
        vector = r.pop("features")
        sites = r.pop("sites")
        flows = r.pop("flows", {})
        out["static_counts"] = r
        graph: dict = {"methods": {}, "witnesses": []}
        for site in sites:
            name = f"dex{site['dex']}/method{site['method']}"
            offset, target = site["offset"], site["target"]
            body = graph["methods"].setdefault(
                name,
                {
                    "instructions": [],
                    "calls": [],
                    "cfg": flows.get((site["dex"], site["method"]), []),
                    "cfg_scope": "normal instruction edges for supported complete methods",
                    "ast": None,
                    "ast_status": "isolated invoke excerpt only",
                    "byte_length": site["size"],
                },
            )
            if "registers" in site:
                if body["ast"] is None:
                    body["ast"] = {"type": "InvokeExpressions", "children": []}
                    body["ast_status"] = "DEX invoke-expression syntax only"
                body["ast"]["children"].append({
                    "type": "Invoke", "offset": offset, "target": target,
                    "arguments": [{"type": "Register", "index": v} for v in site["registers"]],
                })
            body["instructions"].append(
                {
                    "offset": offset,
                    "operation": f"invoke 0x{site['operation']:02x}",
                    "operands": target,
                }
            )
            body["calls"].append({"offset": offset, "target": target})
            e = store.add(
                "static",
                "observation",
                target,
                location=f"{name} byte {offset}",
                note="Static invocation in a bounded method excerpt. Execution is unverified.",
            )
            graph["witnesses"].append(
                {"evidence_id": e.id, "path": [{"from": name, "offset": offset}]}
            )
        out["code_excerpt"] = graph
        out["guest_checks"] = [
            "loopback only",
            "guest DNS, HTTP and ICMP probes failed",
        ]
        store.add(
            "static",
            "metadata",
            f"Guest inspected {r['entries']} archive entries and {r['dex']} DEX files",
            location="offline VM",
        )
        for feature, active in zip(definitions(), vector):
            if active:
                store.add(
                    "static",
                    "permission"
                    if feature["group"] == "RequestedPermissionList"
                    else "api",
                    feature["token"],
                    location="manifest declaration"
                    if feature["group"] == "RequestedPermissionList"
                    else "DEX method table",
                )
        directory = os.getenv("FC_REFERENCE_MODELS")
        if directory:
            try:
                checkpoint = (Path(directory) / "apk.json").read_bytes()
                registry = json.loads(
                    (
                        Path(__file__).resolve().parents[3]
                        / "data/demo/reference_registry.json"
                    ).read_text()
                )["apk"]
                model = json.loads(checkpoint)
                if (
                    hashlib.sha256(checkpoint).hexdigest() != registry["model_sha256"]
                    or model["feature_spec_sha256"] != spec_hash()
                ):
                    raise ValueError("Reference model integrity check failed")
                z = model["intercept"] + sum(
                    a * b for a, b in zip(vector, model["weights"], strict=True)
                )
                out["model"] = {
                    "task": registry["task"],
                    "score": 1 / (1 + math.exp(-z)),
                    "model_sha256": registry["model_sha256"],
                }
                store.add(
                    "ml",
                    "model_score",
                    "Historical malware resemblance "
                    + format(out["model"]["score"], ".3f"),
                    location="VM feature vector",
                    points=max(0.0, 25 * (2 * out["model"]["score"] - 1)),
                    note="Historical malware-profile signal, uncalibrated for current Indian banking fraud.",
                )
            except (OSError, ValueError, KeyError, TypeError):
                out["reference_status"] = "missing or incompatible"
                store.add(
                    "ml",
                    "failure",
                    "Historical checkpoint unavailable",
                    location="reference model",
                )
        if os.getenv("FC_FIELD_MODEL"):
            import numpy as np
            from ..features.serving import FieldScorer

            try:
                scorer = FieldScorer(os.environ["FC_FIELD_MODEL"])
                p = scorer.score_vector(np.asarray(vector, dtype=np.uint8), store)
                out["field_model"] = dict(
                    probability=p, outcome=scorer.outcome, versions=scorer.versions
                )
            except (OSError, ValueError, KeyError, TypeError):
                store.add(
                    "ml",
                    "failure",
                    "Configured field model unavailable",
                    location="field model",
                )
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as e:
        out["guest_status"] = "unavailable or rejected"
        store.add(
            "static",
            "failure",
            "Guest check incomplete (" + type(e).__name__ + ")",
            location="offline VM",
        )
    else:
        out["guest_status"] = "inspected"
    store.add(
        "rule",
        "coverage_gap",
        "Runtime behaviour and publisher identity remain unverified",
        location="APK coverage",
    )
    out.update(
        risk=fuse(store, checks_completed=out["guest_status"] == "inspected" and out["model"] is not None).to_dict(), evidence=store.to_list()
    )
    out["risk"]["assessment_scope"] = "APK identity and static code evidence"
    if store.has_support("known_bad_hash_or_domain"):
        out["risk"].update(verdict="High", band="High", outcome="flagged")
    return out
