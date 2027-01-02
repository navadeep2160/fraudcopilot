"""Validate the whole trace before adding a single observation."""

import hashlib
import json
import re
from pathlib import Path
from ..eval.cohorts import instant


def attach(path, expected, store):
    trace = Path(path)
    try:
        if trace.stat().st_size > 2 * 1024 * 1024:
            raise ValueError("Trace exceeds size limit")
        raw = trace.read_bytes()
        data = json.loads(raw)
        if (
            not re.fullmatch(r"[0-9a-f]{64}", expected)
            or data["apk_sha256"] != expected
        ):
            raise ValueError("Trace APK digest mismatch")
        origin = data["source"]
        if not isinstance(origin, str) or not 0 < len(origin.strip()) <= 200:
            raise ValueError("Missing trace provenance")
        instant(data["collected_at"])
        events = data["events"]
        if not isinstance(events, list) or not 0 < len(events) <= 1000:
            raise ValueError("Invalid event count")
        for event in events:
            if not isinstance(event, dict) or not all(
                isinstance(event.get(k), str) and 0 < len(event[k]) <= 512
                for k in ("kind", "observation", "location")
            ):
                raise ValueError("Invalid trace event")
        digest = hashlib.sha256(raw).hexdigest()
        ids = [
            store.add(
                "imported_dynamic",
                "observation",
                e["observation"],
                location=e["location"],
                supports="imported_observation",
                note=f"{origin} | {data['collected_at']} | {e['kind']} | source SHA-256 {digest}",
            ).id
            for e in events
        ]
        return {
            "status": "imported",
            "source": origin,
            "trace_sha256": digest,
            "evidence_ids": ids,
        }
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        store.add(
            "imported_dynamic",
            "failure",
            "Trace unavailable: " + str(exc)[:200],
            location="supplied trace",
        )
        return {"status": "rejected", "evidence_ids": []}
