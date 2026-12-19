# SPDX-License-Identifier: AGPL-3.0-only
"""Real source-CLI callback acceptance against a closed, self-owned fixture.

No target argument is accepted. Both listeners bind 127.0.0.1 on ephemeral
ports. The target can contact only this fixture's TLS listener, through a fixed
HTTPSConnection; it cannot proxy arbitrary URLs. No models or MCPs are used.

Requires the existing runtime plus cryptography (Kali: python3-cryptography),
only for generating a short-lived fixture certificate. Unmodified certifi code
is copied into the output directory; its copied CA bundle additionally trusts
that certificate, only for the child CLI. No installed bundle, system trust,
production source or TLS verification setting is changed. The fixture key is
removed after the run. Results describe this fixture, not a real-world finding.

    python tools/qa/callback_loopback_acceptance.py --output NEW_DIRECTORY --actor NAME
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import importlib.metadata
import ipaddress
import json
import os
import platform
import re
import shutil
import ssl
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

ROOT = Path(__file__).resolve().parents[2]
CASES = ("hit", "no-hit", "unavailable-poll", "policy-denied", "invalid-utf8-hit", "invalid-utf8-empty")
PROBE = r"loopback-fixture-[0-9a-f]{12}"
CONTROL = r"selfcheck-[0-9a-f]{32}"


def now() -> str:
    return datetime.now(UTC).isoformat()


def write_json(path: Path, value: Any) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def reserve_output(path: Path) -> None:
    # Refuse even an empty existing directory: previous evidence is immutable.
    path.mkdir(parents=True, exist_ok=False)


def callback_path(url: str, port: int) -> str:
    """Accept only the canonical URL of our own generated probe marker."""
    match = re.fullmatch(rf"https://127\.0\.0\.1:{port}(/observe/{PROBE})", url)
    if not 1 <= port <= 65535 or match is None:
        raise ValueError("destination is not this fixture's exact callback marker URL")
    return match.group(1)


def prepare_tls(output: Path) -> tuple[Path, Path, Path]:
    import certifi
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Prometheus loopback fixture")])
    start = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start - timedelta(minutes=1))
        .not_valid_after(start + timedelta(hours=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = output / "fixture-cert.pem", output / "fixture-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    # The generated key is disposable fixture material, never an operator key.
    with key_path.open("xb") as handle:
        os.chmod(key_path, 0o600)
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
    trust = output / "child-trust"
    shutil.copytree(
        Path(certifi.__file__).parent, trust / "certifi", ignore=shutil.ignore_patterns("__pycache__", "*.pyc")
    )
    with (trust / "certifi/cacert.pem").open("ab") as handle:
        handle.write(b"\n" + cert_path.read_bytes())
    return cert_path, key_path, trust


class EventLog:
    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self.lock = threading.Lock()

    def add(self, kind: str, **details: Any) -> None:
        with self.lock:
            if len(self.events) >= 128:
                raise RuntimeError("fixture event budget exhausted")
            self.events.append({"sequence": len(self.events) + 1, "at": now(), "kind": kind, **details})

    def snapshot(self) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.events)


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    _acceptance_thread: threading.Thread


class Handler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(3)

    def reply(self, status: int, body: bytes = b"ok") -> None:
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        pass


@contextmanager
def serve(handler: type[Handler], *, cert: Path | None = None, key: Path | None = None) -> Iterator[FixtureServer]:
    server = FixtureServer(("127.0.0.1", 0), handler)
    try:
        if cert is not None and key is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        server._acceptance_thread = thread
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(timeout=5)
            if thread.is_alive():
                raise RuntimeError("fixture listener failed to stop")
    finally:
        server.server_close()


@contextmanager
def callback_listener(cert: Path, key: Path, mode: str, events: EventLog | None = None) -> Iterator[FixtureServer]:
    log = events if events is not None else EventLog()
    records: list[str] = []
    lock = threading.Lock()
    polls = 0

    class Callback(Handler):
        def do_GET(self) -> None:
            nonlocal polls
            with lock:
                if self.path == "/records":
                    polls += 1
                    status = 503 if mode == "unavailable-poll" and polls == 2 else 200
                    payload = list(records)
                    corrupt = polls == 2 and mode in {"invalid-utf8-hit", "invalid-utf8-empty"}
                    if corrupt:
                        payload.append("fixture metadata")
                    body = json.dumps(payload).encode()
                    if corrupt:
                        body = body.replace(b"fixture metadata", b"fixture metadata \xff")
                    log.add(
                        "poll", status=status, records=list(records), body_hex=body.hex(), peer=self.client_address[0]
                    )
                    self.reply(status, body)
                elif re.fullmatch(rf"/observe/(?:{PROBE}|{CONTROL})", self.path):
                    log.add("observe", path=self.path, peer=self.client_address[0])
                    records.append(self.path)
                    self.reply(200)
                else:
                    log.add("rejected-callback", path=self.path)
                    self.reply(400)

    with serve(Callback, cert=cert, key=key) as server:
        yield server


@contextmanager
def target_listener(port: int, cert: Path, mode: str, log: EventLog) -> Iterator[FixtureServer]:
    class Target(Handler):
        def do_GET(self) -> None:
            try:
                if len(self.path) > 2048:
                    raise ValueError("request too long")
                url = urlsplit(self.path)
                pairs = parse_qsl(url.query, keep_blank_values=True)
                if url.path != "/item" or len(pairs) != 1 or pairs[0][0] != "url":
                    raise ValueError("unexpected fixture route")
                path = callback_path(pairs[0][1], port)
            except ValueError:
                log.add("rejected-target", path=self.path)
                self.reply(400)
                return
            log.add("target", path=self.path, callback=path, peer=self.client_address[0])
            if mode in {"hit", "invalid-utf8-hit"}:
                # Authority is fixed here, never taken from the request URL.
                connection = http.client.HTTPSConnection(
                    "127.0.0.1", port, timeout=3, context=ssl.create_default_context(cafile=str(cert))
                )
                try:
                    connection.request("GET", path)
                    response = connection.getresponse()
                    response.read(32)
                    log.add("forward", path=path, status=response.status)
                finally:
                    connection.close()
            self.reply(200, b'{"fixture":"complete"}')

    with serve(Target) as server:
        yield server


def configurations(target_port: int, callback_port: int, mode: str) -> tuple[dict[str, Any], dict[str, Any]]:
    target = f"http://127.0.0.1:{target_port}"
    callback = f"https://127.0.0.1:{callback_port}"
    program = {
        "program_id": "callback-loopback-fixture",
        "program_name": "Agent-run closed callback fixture",
        "program_url": target,
        "authorization_reference": "Self-owned ephemeral fixture; initiated by the acceptance runner",
        "reviewed_at": datetime.now(UTC).date().isoformat(),
        "reviewed_by": "Acceptance runner (automated fixture policy, not human acceptance)",
        "scope": {
            "in_scope_hosts": ["127.0.0.1"],
            "private_lab_hosts": ["127.0.0.1"],
            "permitted_schemes": ["http"],
            "permitted_ports": [target_port],
            "path_allowlist": ["/item"],
        },
        "activity": {
            "permitted_classes": ["active_validation"],
            "rules_of_engagement": "One fixed request to the owned fixture only; no other assets",
            "prohibited_categories": ["third_party_testing", "state_changes"],
        },
        "limits": {
            "requests_per_second": 1.0,
            "concurrency": 1,
            "maximum_requests": 1,
            "maximum_response_bytes": 4096,
            "maximum_crawl_depth": 0,
            "request_timeout_seconds": 3.0,
        },
        "execution_policy": {
            "tools": {"low_impact_validation": True},
            "vulnerability_validation": {"ssrf_controlled_callback": mode != "policy-denied"},
            "limits": {
                "requests_per_host_per_second": 1.0,
                "max_concurrency": 1,
                "max_requests_per_run": 1,
                "max_response_bytes": 4096,
                "max_crawl_depth": 0,
            },
        },
    }
    app = {
        # Model roles are required configuration data; this CLI does not call them.
        "models": {
            "chat": {"primary": "fixture-primary", "fallback": "fixture-backup", "comparison": "fixture-compare"},
            "embeddings": {"provider": "ollama", "model": "fixture-embedding"},
        },
        "verification": {
            "enabled_skills": ["ssrf"],
            "callback_url": callback + "/observe",
            "callback_poll_url": callback + "/records",
            "max_requests_per_skill": 1,
        },
    }
    return program, app


def check_case(mode: str, exit_code: int, verdict: dict[str, Any], events: list[dict[str, Any]]) -> dict[str, Any]:
    expected = {
        "hit": "vulnerable",
        "no-hit": "not_vulnerable",
        "unavailable-poll": "blocked",
        "policy-denied": "blocked",
        "invalid-utf8-hit": "blocked",
        "invalid-utf8-empty": "blocked",
    }
    target = [event for event in events if event["kind"] == "target"]
    forward = [event for event in events if event["kind"] == "forward"]
    observe = [event for event in events if event["kind"] == "observe"]
    polls = [event for event in events if event["kind"] == "poll"]
    observations = verdict.get("observations", [])
    checks = {
        "outcome": verdict.get("outcome") == expected[mode],
        "exit": exit_code == (2 if expected[mode] == "blocked" else 0),
    }
    if mode == "policy-denied":
        checks.update(
            no_traffic=not events,
            no_observations=not observations,
            policy_reason="policy denied" in verdict.get("rationale", ""),
        )
    else:
        control = [event for event in observe if re.fullmatch(rf"/observe/{CONTROL}", event["path"])]
        hits = [event for event in observe if re.fullmatch(rf"/observe/{PROBE}", event["path"])]
        checks.update(
            one_target=len(target) == 1,
            target_observation=len(observations) == 1
            and observations[0].get("status") == 200
            and not observations[0].get("error"),
            control=len(control) == 1,
            polls=len(polls) == 2
            and [event["status"] for event in polls] == [200, 503 if mode == "unavailable-poll" else 200],
            no_rejections=all(not event["kind"].startswith("rejected") for event in events),
        )
        checks["control_visible"] = bool(control and polls and control[0]["path"] in polls[0]["records"])
        if mode in {"hit", "invalid-utf8-hit"}:
            checks["correlated_fixture_request"] = bool(
                len(hits) == len(forward) == len(target) == 1
                and hits[0]["path"] == forward[0]["path"] == target[0]["callback"]
                and forward[0]["status"] == 200
            )
            if mode == "hit":
                checks["credited_hit"] = bool(
                    hits and observations and hits[0]["path"] in observations[0].get("callback_hits", [])
                )
        else:
            checks["no_probe_callback"] = (
                not hits and not forward and not any(item.get("callback_hits") for item in observations)
            )
        if mode in {"unavailable-poll", "invalid-utf8-hit", "invalid-utf8-empty"}:
            checks["unavailable_reason"] = "poll became unavailable" in verdict.get("rationale", "")
        if mode in {"invalid-utf8-hit", "invalid-utf8-empty"}:
            checks["corrupt_final_body"] = bool(polls and b"\xff" in bytes.fromhex(polls[-1]["body_hex"]))
            checks["withheld_callback_hits"] = not any(item.get("callback_hits") for item in observations)
    return {"passed": all(checks.values()), "checks": checks}


def source_manifest() -> dict[str, str]:
    paths = [
        *ROOT.glob("src/**/*.py"),
        *ROOT.glob("tests/**/*.py"),
        ROOT / "run_prometheus.py",
        Path(__file__),
        ROOT / "tools/qa/kali_install_check.py",
        ROOT / "pyproject.toml",
        ROOT / "uv.lock",
        ROOT / ".github/workflows/compatibility.yml",
        ROOT / ".pre-commit-config.yaml",
    ]
    return {
        path.relative_to(ROOT).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(set(paths))
    }


def run_case(output: Path, mode: str, cert: Path, key: Path, trust: Path) -> dict[str, Any]:
    case = output / mode
    case.mkdir()
    events = EventLog()
    with (
        callback_listener(cert, key, mode, events) as callback,
        target_listener(callback.server_port, cert, mode, events) as target,
    ):
        program, app = configurations(target.server_port, callback.server_port, mode)
        write_json(case / "program.yaml", program)
        write_json(case / "app.yaml", app)
        argv = [
            sys.executable,
            str(ROOT / "run_prometheus.py"),
            "verify",
            "run",
            "--skill",
            "ssrf",
            "--url",
            f"http://127.0.0.1:{target.server_port}/item?url=initial",
            "--parameter",
            "url",
            "--program",
            str(case / "program.yaml"),
            "--config",
            str(case / "app.yaml"),
            "--json",
        ]
        env = {
            **os.environ,
            "PROMETHEUS_HOME": str(case / "home"),
            "PROMETHEUS_CALLBACK_TOKEN": "loopback-fixture",
            "PYTHONPATH": str(trust),
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "NO_COLOR": "1",
        }
        started = now()
        try:
            result = subprocess.run(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=90)
            code, stdout, stderr = result.returncode, result.stdout, result.stderr
        except subprocess.TimeoutExpired as exc:
            code, stdout, stderr = -1, exc.stdout or b"", exc.stderr or b""
        ended = now()
    (case / "stdout.log").write_bytes(stdout)
    (case / "stderr.log").write_bytes(stderr)
    captured = events.snapshot()
    write_json(case / "events.json", captured)
    try:
        verdict = json.loads(stdout.decode("utf-8"))
        if not isinstance(verdict, dict):
            verdict = {}
    except (ValueError, UnicodeError):
        verdict = {}
    receipt = {
        "case": mode,
        "argv": argv,
        "started": started,
        "ended": ended,
        "exit_code": code,
        "verdict": verdict,
        **check_case(mode, code, verdict, captured),
        "listeners_stopped": not callback._acceptance_thread.is_alive() and not target._acceptance_thread.is_alive(),
    }
    receipt["passed"] = receipt["passed"] and receipt["listeners_stopped"]
    receipt["artifacts_sha256"] = {
        name: hashlib.sha256((case / name).read_bytes()).hexdigest()
        for name in ("program.yaml", "app.yaml", "stdout.log", "stderr.log", "events.json")
    }
    write_json(case / "receipt.json", receipt)
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="New evidence directory; existing paths are refused")
    parser.add_argument(
        "--actor", required=True, help="Actual initiating agent or operator; not a human acceptance claim"
    )
    args = parser.parse_args()
    output = args.output.resolve()
    reserve_output(output)
    before = source_manifest()
    write_json(output / "source-before.json", before)
    summary: dict[str, Any] = {
        "actor": args.actor,
        "started": now(),
        "platform": platform.platform(),
        "python": sys.version,
        "cases": [],
        "scope": "closed self-owned loopback fixture only",
    }
    key = output / "fixture-key.pem"
    try:
        import certifi

        installed_bundle = Path(certifi.where())
        bundle_before = hashlib.sha256(installed_bundle.read_bytes()).hexdigest()
        cert, key, trust = prepare_tls(output)
        summary["tls_trust"] = {
            "method": "unmodified certifi package copy, copied CA bundle plus short-lived fixture certificate",
            "certifi_version": importlib.metadata.version("certifi"),
            "installed_bundle_before_sha256": bundle_before,
            "child_bundle_sha256": hashlib.sha256((trust / "certifi/cacert.pem").read_bytes()).hexdigest(),
            "fixture_certificate_sha256": hashlib.sha256(cert.read_bytes()).hexdigest(),
        }
        for mode in CASES:
            result = run_case(output, mode, cert, key, trust)
            summary["cases"].append(result)
            print(f"{mode}: {'PASS' if result['passed'] else 'FAIL'}", flush=True)
        bundle_after = hashlib.sha256(installed_bundle.read_bytes()).hexdigest()
        summary["tls_trust"]["installed_bundle_after_sha256"] = bundle_after
        if bundle_before != bundle_after:
            raise RuntimeError("installed CA bundle changed during acceptance")
    except Exception as exc:  # retain an honest failed receipt, including setup failures
        summary["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        key.unlink(missing_ok=True)
        summary["fixture_key_removed"] = not key.exists()
        after = source_manifest()
        write_json(output / "source-after.json", after)
        summary.update(
            ended=now(),
            source_unchanged=before == after,
            passed=len(summary["cases"]) == len(CASES)
            and all(item["passed"] for item in summary["cases"])
            and before == after
            and "error" not in summary,
        )
        write_json(output / "results.json", summary)
    print(str(output / "results.json"))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
