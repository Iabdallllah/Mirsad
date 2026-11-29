"""Unit tests for ephemeral, sanitized target HTTP observation capture."""

from __future__ import annotations

import json

import pytest

from mirsad_worker.egress import GuardedResponse
from mirsad_worker.observations import ObservationCollector
from mirsad_worker.sanitizer import REDACTED

from .conftest import CANARY


def _response(
    url: str = "https://app.example.com/api/items?token=secret",
    *,
    status: int = 200,
    headers: tuple[tuple[str, str], ...] = (("Content-Type", "application/json"),),
    body: str = '{"ok": true}',
) -> GuardedResponse:
    return GuardedResponse(
        status_code=status,
        headers=headers,
        content=body.encode("utf-8"),
        url=url,
    )


def test_observation_collector_sanitizes_headers_bodies_and_paths() -> None:
    collector = ObservationCollector()
    collector.record(
        "get",
        _response(
            url="https://app.example.com/users/42?token=raw",
            status=500,
            headers=(
                ("Content-Type", "application/json"),
                ("Set-Cookie", f"session={CANARY}; HttpOnly"),
                ("X-Api-Key", "sk_live_secret_123456789"),
                ("X-Hint", f"password={CANARY}"),
            ),
            body=json.dumps(
                {
                    "error": "Database error",
                    "token": CANARY,
                    "contact": "victim@example.com",
                }
            ),
        ),
    )

    items = collector.snapshot()
    assert len(items) == 1
    obs = items[0]
    assert obs.method == "GET"
    assert obs.path == "/users/{id}"
    assert obs.status_code == 500
    serialized = json.dumps(obs.to_dict())
    assert CANARY not in serialized
    assert "sk_live_secret" not in serialized
    assert "victim@example.com" not in serialized
    assert REDACTED in serialized


def test_observation_collector_deduplicates_by_method_path_and_status() -> None:
    collector = ObservationCollector(max_entries=2)
    collector.record("GET", _response(url="https://app.example.com/users/1", status=200))
    collector.record("GET", _response(url="https://app.example.com/users/2", status=200))
    collector.record("GET", _response(url="https://app.example.com/users/3", status=500))
    collector.record("GET", _response(url="https://app.example.com/other", status=200))

    items = collector.snapshot()
    assert len(items) == 2
    assert [(item.path, item.status_code) for item in items] == [
        ("/users/{id}", 200),
        ("/users/{id}", 500),
    ]


def test_observation_collector_caps_body_and_rejects_invalid_limits() -> None:
    collector = ObservationCollector(max_body_chars=50)
    collector.record(
        "GET",
        _response(
            headers=(("Content-Type", "text/plain"),),
            body=("A" * 200) + f" password={CANARY}",
        ),
    )
    assert len(collector.snapshot()[0].body_excerpt) <= 50
    assert CANARY not in collector.snapshot()[0].body_excerpt

    with pytest.raises(ValueError):
        ObservationCollector(max_entries=0)
    with pytest.raises(ValueError):
        ObservationCollector(max_body_chars=-1)
    with pytest.raises(ValueError):
        ObservationCollector(max_headers=-1)
