"""Pipeline canary suite: planted secrets never survive recon or playbooks.

The sanitizer boundary tests cover storage helpers directly. This suite drives
the real crawler and deterministic playbooks against a loopback application and
asserts that planted secrets never appear anywhere in the serialized result,
including the Coverage Receipt and finding evidence (AGENTS.md §7, §14).
"""

from __future__ import annotations

import json
from collections.abc import Iterator

import pytest

from mirsad_worker.scan import DeterministicScanEngine
from tests.conftest import CANARY, MockSite, make_client
from tests.test_scan_pipeline import _configure_site

DOMAIN_ID = "11111111-2222-3333-4444-555555555555"
EXTRA_SECRETS = ("super-secret-value", "SECRET_KEY", "DB_PASSWORD")


@pytest.fixture
def site() -> Iterator[MockSite]:
    server = MockSite()
    server.start()
    try:
        yield server
    finally:
        server.stop()


@pytest.mark.asyncio
async def test_scan_pipeline_never_leaks_planted_secrets(site: MockSite) -> None:
    _configure_site(site)
    client = make_client(site)
    engine = DeterministicScanEngine(
        client,
        domain_id=DOMAIN_ID,
        max_seconds=None,
    )

    result = await engine.run()
    serialized = json.dumps(result.to_dict(), sort_keys=True)

    assert CANARY not in serialized
    for secret in EXTRA_SECRETS:
        assert secret not in serialized

    env_finding = next(
        finding
        for finding in result.findings
        if finding.vuln_type.value == "exposed_secret"
        and finding.endpoint_path == "/.env"
    )
    assert env_finding.evidence["body_stored"] is False
    assert "body_sha256" in env_finding.evidence
