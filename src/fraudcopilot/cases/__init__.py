"""Local case and audit storage with transactional, append-only events."""

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3


def encoded(value):
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def digest(data):
    return hashlib.sha256(data.encode()).hexdigest()


class Cases:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, report TEXT NOT NULL, review INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, body TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL UNIQUE);
            CREATE TRIGGER IF NOT EXISTS immutable_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'immutable event'); END;
            CREATE TRIGGER IF NOT EXISTS immutable_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'immutable event'); END;
            """)

    def connect(self):
        return sqlite3.connect(self.path, timeout=15)

    def append(self, db, actor, action, case, payload):
        if not actor.strip() or len(actor) > 128:
            raise ValueError("Invalid analyst identity")
        last = db.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
        previous = last[0] if last else "0" * 64
        body = encoded(
            {
                "when": datetime.now(timezone.utc).isoformat(),
                "actor": actor,
                "action": action,
                "case": case,
                "payload": payload,
            }
        )
        db.execute(
            "INSERT INTO events(body,previous,hash) VALUES(?,?,?)",
            (body, previous, digest(previous + body)),
        )

    def save(self, report, actor):
        data = encoded(report)
        key = digest(data)
        review = int(
            report["risk"].get("outcome") == "escalated"
            or report["risk"]["band"] == "Needs Verification"
        )
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            added = db.execute(
                "INSERT OR IGNORE INTO cases VALUES(?,?,?)", (key, data, review)
            ).rowcount
            if added:
                self.append(
                    db,
                    actor,
                    "intake",
                    key,
                    {
                        "report_hash": key,
                        "evidence_hash": digest(encoded(report.get("evidence", []))),
                        "review": review,
                    },
                )
        return key

    def label(self, key, actor, label, source):
        if (
            label not in ("benign", "fraud", "uncertain")
            or not source.strip()
            or len(source) > 500
        ):
            raise ValueError("A label and its provenance are required")
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            if not db.execute("SELECT 1 FROM cases WHERE id=?", (key,)).fetchone():
                raise KeyError(key)
            self.append(db, actor, "label", key, {"label": label, "source": source})
            db.execute(
                "UPDATE cases SET review=? WHERE id=?", (int(label == "uncertain"), key)
            )

    def queue(self):
        with closing(self.connect()) as db:
            return [
                r[0]
                for r in db.execute("SELECT id FROM cases WHERE review=1 ORDER BY id")
            ]

    def verify(self):
        previous = "0" * 64
        states = {}
        with closing(self.connect()) as db:
            db.execute("BEGIN")
            for body, prev, sha in db.execute(
                "SELECT body,previous,hash FROM events ORDER BY id"
            ):
                if prev != previous or digest(prev + body) != sha:
                    return False
                previous = sha
                event = json.loads(body)
                key = event["case"]
                if event["action"] == "intake":
                    if key in states or key != event["payload"]["report_hash"]:
                        return False
                    states[key] = event["payload"]["review"]
                elif key in states and event["action"] == "label":
                    states[key] = int(event["payload"]["label"] == "uncertain")
                else:
                    return False
            rows = db.execute("SELECT id,report,review FROM cases").fetchall()
            return len(rows) == len(states) and all(
                digest(r) == k and states.get(k) == v for k, r, v in rows
            )
