# SPDX-License-Identifier: AGPL-3.0-only
"""Scripted owned-lab acceptance run.

Starts the loopback fixture, drives the real CLI end to end in an isolated
``PROMETHEUS_HOME``, and writes a transcript you can publish. Nothing is faked:
every command's exit code and output are recorded as they happened, and a
command that fails is reported as a failure.

    python tools/lab/acceptance.py --output tmp/lab-acceptance

The fixture binds loopback only. The run contacts nothing else; the analysis
step uses the locally configured Ollama models.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tools" / "lab" / "loopback_lab.py"
AUTHORIZATION_NOTE = (
    "Operator-owned loopback fixture on 127.0.0.1; this session is the written "
    "authorization record and permits bounded passive collection."
)
THREAT_MODEL = (
    "An unauthenticated remote visitor can reach an internet-exposed deployment "
    "of the lab application. No credentials are available to the visitor."
)


@dataclass
class Step:
    name: str
    argv: list[str]
    exit_code: int
    output: str
    required: bool = True
    note: str = ""


@dataclass
class Transcript:
    fixture_url: str
    home: str
    provisioned: list[str] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    finding_ids: list[str] = field(default_factory=list)
    run_id: str | None = None


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def wait_ready(url: str, timeout: float = 20.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:  # noqa: S310 - fixed loopback URL
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    raise SystemExit(f"fixture did not answer on {url}")


def run_step(
    name: str,
    argv: list[str],
    *,
    home: Path,
    required: bool = True,
    note: str = "",
    timeout: int = 1800,
) -> Step:
    environment = {**os.environ, "PROMETHEUS_HOME": str(home)}
    completed = subprocess.run(
        argv,
        cwd=ROOT,
        env=environment,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    output = (completed.stdout or "") + (completed.stderr or "")
    print(f"\n$ {' '.join(argv)}\n[exit {completed.returncode}]\n{output}", flush=True)
    return Step(name=name, argv=argv, exit_code=completed.returncode, output=output, required=required, note=note)


def parse_run_id(step: Step) -> str | None:
    for line in step.output.splitlines():
        if line.startswith("Assessment active: "):
            return line.split(": ", 1)[1].strip()
    return None


def read_finding_ids(home: Path) -> list[str]:
    database = home / "state" / "prometheus.sqlite3"
    if not database.is_file():
        return []
    connection = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        rows = connection.execute("SELECT finding_id FROM findings ORDER BY created_at DESC, rowid DESC").fetchall()
    finally:
        connection.close()
    return [row[0] for row in rows]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Owned-lab acceptance run")
    parser.add_argument("--output", type=Path, default=ROOT / "tmp" / "lab-acceptance")
    parser.add_argument("--port", type=int, default=0, help="Fixture port; 0 picks a free one.")
    parser.add_argument("--maximum-actions", type=int, default=5)
    args = parser.parse_args(argv)

    output = args.output.expanduser().resolve()
    home = output / "home"
    if (home / "state").exists():
        raise SystemExit(f"{home} already contains an acceptance run; choose a new --output directory")
    home.mkdir(parents=True, exist_ok=True)
    port = args.port or free_port()
    url = f"http://127.0.0.1:{port}/"
    executable = [sys.executable, "-m", "prometheus"]

    # The product resolves its skill library under the application root, which is
    # PROMETHEUS_HOME when that override is set. Copy the shipped library in so the
    # analysis stage sees the same skills an installed deployment would.
    skills_target = home / "skills"
    if not skills_target.exists():
        shutil.copytree(ROOT / "skills", skills_target)

    fixture_log = output / "fixture.log"
    with fixture_log.open("w", encoding="utf-8") as log:
        fixture = subprocess.Popen(
            [sys.executable, str(FIXTURE), "--port", str(port)],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=subprocess.STDOUT,
        )
        transcript = Transcript(
            fixture_url=url,
            home=str(home),
            provisioned=[f"{ROOT / 'skills'} -> {skills_target}"],
        )
        try:
            wait_ready(url)
            profile = home / "engagements" / "lab" / "program.yaml"

            transcript.steps.append(
                run_step(
                    "create-engagement",
                    [
                        *executable,
                        "engagement",
                        "create",
                        "--name",
                        "lab",
                        "--lab",
                        "--target",
                        url,
                        "--operator",
                        "lab-operator",
                        "--yes",
                    ],
                    home=home,
                    note="New lab profile permits collection and local analysis; no active-test permission is inferred.",
                )
            )
            transcript.steps.append(run_step("show-engagement", [*executable, "engagement", "show", "lab"], home=home))
            transcript.steps.append(
                run_step(
                    "plan-only",
                    [*executable, "recon", "run", "--target", url, "--engagement", "lab", "--plan-only"],
                    home=home,
                )
            )
            start = run_step(
                "assessment-start",
                [*executable, "assessment", "start", "--engagement", "lab", "--operator", "lab-operator"],
                home=home,
            )
            transcript.steps.append(start)
            transcript.run_id = parse_run_id(start)
            if transcript.run_id is None:
                raise SystemExit("assessment start did not print a run id")

            transcript.steps.append(
                run_step(
                    "assessment-sequence",
                    [
                        *executable,
                        "assessment",
                        "sequence",
                        "--program",
                        str(profile),
                        "--run",
                        transcript.run_id,
                        "--target",
                        url,
                        "--max-actions",
                        str(args.maximum_actions),
                    ],
                    home=home,
                    timeout=3600,
                )
            )
            transcript.steps.append(
                run_step(
                    "assessment-status",
                    [*executable, "assessment", "status", "--run", transcript.run_id],
                    home=home,
                )
            )
            transcript.steps.append(run_step("results", [*executable, "results"], home=home))
            transcript.steps.append(run_step("finding-list", [*executable, "finding", "list"], home=home))

            transcript.finding_ids = read_finding_ids(home)
            if transcript.finding_ids:
                finding_id = transcript.finding_ids[0]
                transcript.steps.append(
                    run_step("finding-show", [*executable, "finding", "show", "--finding", "1"], home=home)
                )
                transcript.steps.append(
                    run_step(
                        "report-draft",
                        [
                            *executable,
                            "report",
                            "draft",
                            "--finding-id",
                            finding_id,
                            "--threat-model",
                            THREAT_MODEL,
                            "--severity",
                            "low",
                            "--severity-rationale",
                            "Observable configuration weakness without demonstrated impact.",
                        ],
                        home=home,
                        required=False,
                        note="Requires a finding with linked evidence; a blocked draft is recorded as such.",
                    )
                )
        finally:
            fixture.terminate()
            try:
                fixture.wait(timeout=10)
            except subprocess.TimeoutExpired:
                fixture.kill()

    payload = asdict(transcript)
    (output / "transcript.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output / "transcript.md").write_text(render_markdown(transcript), encoding="utf-8")

    failed = [step for step in transcript.steps if step.required and step.exit_code != 0]
    print("\nSummary:", file=sys.stderr)
    for step in transcript.steps:
        print(f"  {step.exit_code:>3}  {step.name}", file=sys.stderr)
    print(f"Findings recorded: {len(transcript.finding_ids)}", file=sys.stderr)
    print(f"Transcript: {output / 'transcript.md'}", file=sys.stderr)
    return 1 if failed else 0


def render_markdown(transcript: Transcript) -> str:
    lines = [
        "# Owned-lab acceptance transcript",
        "",
        f"- Fixture: `{transcript.fixture_url}` (loopback only)",
        f"- Isolated `PROMETHEUS_HOME`: `{transcript.home}`",
        f"- Provisioned into the home: {', '.join(f'`{item}`' for item in transcript.provisioned) or 'none'}",
        f"- Assessment run: `{transcript.run_id}`",
        f"- Findings recorded: {len(transcript.finding_ids)}",
        "",
    ]
    for step in transcript.steps:
        flag = "" if step.exit_code == 0 else " **(non-zero exit)**"
        lines += [
            f"## {step.name}{flag}",
            "",
            "```console",
            "$ " + " ".join(step.argv),
            f"# exit code: {step.exit_code}",
            "```",
            "",
        ]
        if step.note:
            lines += [step.note, ""]
        lines += ["```text", step.output.strip() or "(no output)", "```", ""]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    sys.exit(main())
