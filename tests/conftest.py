# SPDX-License-Identifier: AGPL-3.0-only
"""Keep automatically generated assessment pages inside each test's workspace."""

import pytest


@pytest.fixture(autouse=True)
def isolate_result_exports(monkeypatch, tmp_path):
    monkeypatch.setenv("PROMETHEUS_RESULTS_DIR", str(tmp_path / "generated-results"))
