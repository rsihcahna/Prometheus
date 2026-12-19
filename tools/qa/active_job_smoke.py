# SPDX-License-Identifier: AGPL-3.0-only
"""Real HTTP smoke test against a short-lived, owned loopback SQL fixture only."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import threading
from datetime import date
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import yaml

from prometheus.config import ProgramConfig
from prometheus.scan_jobs import create_job, read_job, run_job


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", required=True, type=Path)
    args = parser.parse_args()
    repository = Path(__file__).resolve().parents[2]
    root = args.workspace.resolve()
    root.mkdir(parents=True, exist_ok=True)
    if (root / "state").exists():
        raise ValueError("Use a new isolated QA workspace; existing run data will not be replaced")
    (root / "config").mkdir(exist_ok=True)
    shutil.copy2(repository / "config/app.yaml", root / "config/app.yaml")
    exchanges = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def reply(self, text: str, media="text/html"):
            raw = text.encode()
            self.send_response(200)
            self.send_header("Content-Type", media)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def do_GET(self):
            exchanges.append({"method": self.command, "path": self.path})
            if self.path == "/robots.txt":
                self.reply("User-agent: *\nAllow: /", "text/plain")
            else:
                self.reply(
                    '<form method="post" action="/doLogin"><input name="uid"><input name="passw" type="password"></form>'
                    + "".join(f'<a href="/page{i}">Page</a>' for i in range(40))
                )

        def do_HEAD(self):
            exchanges.append({"method": self.command, "path": self.path})
            self.reply("")

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            exchanges.append(
                {"method": self.command, "path": self.path, "body_sha256": hashlib.sha256(raw).hexdigest()}
            )
            if self.path != "/doLogin":
                self.send_error(404)
                return
            fields = parse_qs(raw.decode(), keep_blank_values=True)
            uid, password = fields.get("uid", [""])[0], fields.get("passw", [""])[0]
            with sqlite3.connect(":memory:") as database:
                database.execute("CREATE TABLE users(uid TEXT, passw TEXT)")
                try:
                    # Intentionally flawed, ephemeral empty fixture. No real users/data.
                    database.execute(f"SELECT uid FROM users WHERE uid='{uid}' AND passw='{password}'").fetchall()
                    text = "Login failed"
                except sqlite3.Error as exc:
                    text = "sqlite3.OperationalError: " + str(exc)
            self.reply(text, "text/plain")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://127.0.0.1:{server.server_port}/"
    data = yaml.safe_load((repository / "config/programs/local-owned-target.example.yaml").read_text())
    data.update(
        program_id="active-owned-loopback",
        program_name="Owned active HTTP SQL fixture",
        program_url=target,
        authorization_reference="Owned QA process: bounded GET/HEAD and fixed three-request POST SQL differential against ephemeral empty SQLite only",
        reviewed_at=date.today().isoformat(),
        reviewed_by="codex-owned-fixture",
    )
    data["scope"]["permitted_ports"] = [server.server_port]
    data["activity"]["permitted_classes"] = ["passive_collection", "low_impact_validation", "active_validation"]
    data["activity"]["rules_of_engagement"] = data["authorization_reference"]
    data["limits"].update(maximum_requests=30, requests_per_second=20.0)
    policy = data["execution_policy"]
    policy["tools"] = {"passive_recon": True, "low_impact_validation": True, "header_security_observation": True}
    policy["enabled_mcp_servers"] = []
    policy["mcp_tool_allowlist"] = []
    policy["vulnerability_validation"] = {"sqli_non_destructive": True, "xss_safe_poc": True}
    policy["limits"].update(max_requests_per_run=30, requests_per_host_per_second=20.0)
    program = ProgramConfig.model_validate(data)
    os.chdir(root)
    try:
        job = create_job(
            target, program=program, authorized_check="active", no_analysis=True, output_root=root / "results"
        )
        run_job(job)
        saved = read_job(job.path)
        if saved.stage != "completed" or saved.run_webpage is None:
            raise AssertionError(saved.message)
        assessment = json.loads((saved.run_webpage.parent / "assessment.json").read_text())
        assert any(row["method"] == "POST" for row in exchanges), exchanges
        assert assessment["overview"]["active_validations"] >= 3
        assert assessment["overview"]["verified_findings"] == 0
        assert len(exchanges) <= 30
        assert any("SQL error differential signal" in text for text in saved.validation_summary["sql_results"])
        with sqlite3.connect(saved.database_path.resolve().as_uri() + "?mode=ro", uri=True) as audit:
            model_calls = audit.execute("SELECT COUNT(*) FROM llm_calls WHERE run_id=?", (saved.run_id,)).fetchone()[0]
            audited_requests = audit.execute(
                "SELECT COUNT(*) FROM requests WHERE run_id=?", (saved.run_id,)
            ).fetchone()[0]
        assert model_calls == 0
        assert audited_requests == len(exchanges)
        result = {
            "target": target,
            "stage": saved.stage,
            "run_id": saved.run_id,
            "exchanges": exchanges,
            "active_validations": assessment["overview"]["active_validations"],
            "validation": saved.validation_summary,
            "verified_findings": 0,
            "model_calls": model_calls,
            "audited_requests": audited_requests,
            "webpage": str(saved.run_webpage),
        }
        (root / "acceptance.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(json.dumps({key: value for key, value in result.items() if key != "exchanges"}, indent=2))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


if __name__ == "__main__":
    main()
