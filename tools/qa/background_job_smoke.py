# SPDX-License-Identifier: AGPL-3.0-only
"""Prove a detached worker survives its submitting terminal without any HTTP."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from prometheus.local_locks import local_lock
from prometheus.scan_jobs import create_job, read_job, spawn_worker


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", type=Path)
    parser.add_argument("--submit-job", type=Path, help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    if arguments.submit_job is not None:
        spawn_worker(read_job(arguments.submit_job))
        return
    script = Path(__file__).resolve()
    root = (arguments.workspace or Path(tempfile.mkdtemp(prefix="prometheus-background-qa-"))).resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.chdir(root)
    os.environ["PROMETHEUS_RESULTS_DIR"] = str(root / "results")
    job = create_job("https://app.example.test/", source_url="https://rules.example.test/policy")
    job.path.with_suffix(".cancel").touch()
    start = time.monotonic()
    # Hold the worker until its submitting process has exited. Releasing this
    # lock afterwards proves that the worker can continue beyond that lifetime.
    with local_lock(job.path.with_suffix(".worker.lock")):
        subprocess.run([sys.executable, str(script), "--submit-job", str(job.path)], check=True)
    submit_seconds = time.monotonic() - start
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        saved = read_job(job.path)
        if saved.stage in {"cancelled", "failed"}:
            break
        time.sleep(0.1)
    assert saved.stage == "cancelled", saved.message
    assert submit_seconds < 5, submit_seconds
    assert not (root / "state/prometheus.sqlite3").exists()
    assert not job.path.with_suffix(".source-audit.jsonl").exists()
    assert saved.webpage.is_file()
    print(f"PASS submitting process exited in {submit_seconds:.3f}s; detached worker continued afterwards")
    print("PASS worker persisted cancellation without fetching the source or target")
    print("PASS results page retained; no assessment database created")
    print("QA workspace:", root)


if __name__ == "__main__":
    main()
