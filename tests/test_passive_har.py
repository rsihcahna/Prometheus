# SPDX-License-Identifier: AGPL-3.0-only
"""Complete saved HAR headers have different evidential limits from crawl rows."""

import hashlib
import json
import socket
from pathlib import Path

from prometheus.caido import import_har
from prometheus.config import load_program_config
from prometheus.database import Database
from prometheus.passive_observations import analyze_saved_run
from prometheus.scope import create_run_snapshot


def test_imported_complete_headers_and_echo_keep_exact_har_evidence_without_secrets(tmp_path, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("Saved HAR analysis must never resolve a target")

    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    source = json.loads(Path("tests/fixtures/phase8_caido_har.json").read_text(encoding="utf-8"))
    response = source["log"]["entries"][0]["response"]
    response["headers"] = [{"name": "Set-Cookie", "value": "JSESSIONID=synthetic-private-value; Path=/"}]
    response["content"] = {"text": "<p>INERT_MARKER_FIXTURE</p>", "mimeType": "text/html"}
    submitted = source["log"]["entries"][2]
    submitted["request"]["postData"] = {
        "mimeType": "application/x-www-form-urlencoded",
        "text": "q=FORM_CANARY_FIXTURE",
    }
    submitted["response"]["content"] = {"text": "<p>FORM_CANARY_FIXTURE</p>", "mimeType": "text/html"}
    file = tmp_path / "saved.har"
    file.write_text(json.dumps(source), encoding="utf-8")
    database = Database(tmp_path / "state.sqlite3")
    snapshot = create_run_snapshot(load_program_config("config/programs/example-program.yaml"))
    result = import_har(database, file, snapshot, data_root=tmp_path / "raw")
    database.close()
    before = (tmp_path / "state.sqlite3").read_bytes()
    report = analyze_saved_run(tmp_path / "state.sqlite3", result.run_id, data_root=tmp_path / "raw")
    assert (tmp_path / "state.sqlite3").read_bytes() == before
    rules = {row.rule_id for row in report.observations}
    assert {
        "passive.session_cookie_flags.v1",
        "passive.missing_csp.v1",
        "passive.missing_hsts.v1",
        "passive.reflected_input.v1",
    } <= rules
    assert all(row.artifact_hash == hashlib.sha256(file.read_bytes()).hexdigest() for row in report.observations)
    assert all("HAR import:" in row.location for row in report.observations)
    assert all(row.start_byte is None for row in report.observations)
    assert sum(row.rule_id == "passive.reflected_input.v1" for row in report.observations) == 2
    assert "synthetic-private-value" not in json.dumps(report.to_dict())
    assert not report.gaps
