"""OpenAPI schema contract test (plan.md §6, §13.1)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.main import create_app


def test_openapi_document_matches_app(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "development")
    app = create_app()
    expected = app.openapi()
    spec_path = Path(__file__).resolve().parents[1] / "openapi.json"
    committed = json.loads(spec_path.read_text(encoding="utf-8"))
    assert committed == expected, "services/api/openapi.json is out of date with API schemas"
