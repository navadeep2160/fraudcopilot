"""Exercise restart of our own private worker and a bounded guest timeout on a signed fixture."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

import httpx


@contextmanager
def service(db, seconds):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        port = sock.getsockname()[1]
        process = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "fraudcopilot.live.app:create_app",
                "--factory",
                "--fd",
                str(sock.fileno()),
                "--no-access-log",
            ],
            env={
                **os.environ,
                "FC_LIVE_DB": str(db),
                "FC_VM_TIMEOUT_SECONDS": str(seconds),
            },
            pass_fds=(sock.fileno(),),
            start_new_session=True,
        )
        try:
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=150
            ) as client:
                client.get("/health").raise_for_status()
                yield client, process
        finally:
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=150)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    fixture = {
        "kind": "apk",
        "file": "".join(Path("tests/fixtures/inventory.b64").read_text().split()),
    }
    with tempfile.TemporaryDirectory() as folder:
        db = Path(folder) / "test.sqlite"
        with service(db, 120) as (client, process):
            start = time.monotonic()
            job = client.post("/api/jobs", json=fixture).raise_for_status().json()
            path = "/api/jobs/" + job["id"]
            headers = {"X-Job-Token": job["token"]}
            for _ in range(100):
                if (
                    client.get(path, headers=headers).raise_for_status().json()["state"]
                    == "running"
                ):
                    break
                time.sleep(0.02)
            else:
                raise RuntimeError(
                    "The isolated test job never entered its running state"
                )
            # This private process group was created above solely for this test.
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=10)
        with service(db, 120) as (client, _):
            stream = client.get(path + "/events", headers=headers).raise_for_status()
            history = [
                json.loads(line[6:])["state"]
                for line in stream.text.splitlines()
                if line.startswith("data: ")
            ]
            result = (
                client.get(path + "/report.json", headers=headers)
                .raise_for_status()
                .json()
            )
            assert (
                history == ["queued", "running", "interrupted", "running", "complete"]
                and result["guest_status"] == "inspected"
            )
            resumed = {
                "states": history,
                "input_sha256": result["sha256"],
                "total_seconds": round(time.monotonic() - start, 3),
            }
        with service(db, 1) as (client, _):
            job = client.post("/api/jobs", json=fixture).raise_for_status().json()
            path = "/api/jobs/" + job["id"]
            headers = {"X-Job-Token": job["token"]}
            client.get(path + "/events", headers=headers).raise_for_status()
            report = (
                client.get(path + "/report.json", headers=headers)
                .raise_for_status()
                .json()
            )
            failure = [
                e["value"] for e in report["evidence"] if "TimeoutExpired" in e["value"]
            ]
            assert failure and report["risk"]["verdict"] == "Needs Verification"
    args.out.write_text(
        json.dumps(
            {
                "scope": "signed authored APK and a disposable local database",
                "forced_worker_exit_and_sqlite_reopen": resumed,
                "guest_timeout": {
                    "verdict": report["risk"]["verdict"],
                    "evidence": failure,
                },
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    main()
