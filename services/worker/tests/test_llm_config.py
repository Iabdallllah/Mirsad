"""Router config loading: fail-closed terms, key skipping, and BYOK."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from mirsad_worker.llm import (
    LiteLLMProvider,
    MockLLMProvider,
    build_providers,
    build_router_from_config,
    load_provider_specs,
)
from mirsad_worker.llm.config import ProviderSpec


def _write(tmp_path: Path, payload: object) -> Path:
    path = tmp_path / "litellm.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _provider(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "name": "openrouter",
        "kind": "litellm",
        "model": "openrouter/example-model",
        "api_key_env": "OPENROUTER_API_KEY",
        "zdr": True,
        "no_training": True,
    }
    base.update(overrides)
    return base


def test_mock_provider_config_loads_without_credentials(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        {
            "providers": [
                {
                    "name": "mock",
                    "kind": "mock",
                    "model": "mock/deterministic",
                    "zdr": True,
                    "no_training": True,
                }
            ]
        },
    )

    specs = load_provider_specs(path)
    providers = build_providers(specs, environ={})

    assert len(providers) == 1
    assert isinstance(providers[0], MockLLMProvider)
    assert providers[0].name == "mock"


def test_litellm_provider_is_skipped_without_a_key(tmp_path: Path) -> None:
    specs = load_provider_specs(_write(tmp_path, {"providers": [_provider()]}))

    providers = build_providers(specs, environ={})

    assert providers == ()


def test_litellm_provider_uses_the_environment_key(tmp_path: Path) -> None:
    specs = load_provider_specs(_write(tmp_path, {"providers": [_provider()]}))

    providers = build_providers(
        specs,
        environ={"OPENROUTER_API_KEY": "environment-secret"},
    )

    assert len(providers) == 1
    assert isinstance(providers[0], LiteLLMProvider)
    assert "environment-secret" not in repr(providers[0])


def test_byok_overrides_the_environment_key(tmp_path: Path) -> None:
    specs = load_provider_specs(_write(tmp_path, {"providers": [_provider()]}))

    providers = build_providers(
        specs,
        environ={"OPENROUTER_API_KEY": "environment-secret"},
        byok={"openrouter": "customer-secret"},
    )

    assert len(providers) == 1
    assert isinstance(providers[0], LiteLLMProvider)
    assert "customer-secret" not in repr(providers[0])


def test_provider_without_approved_terms_is_rejected(tmp_path: Path) -> None:
    specs = load_provider_specs(
        _write(tmp_path, {"providers": [_provider(zdr=False)]})
    )

    with pytest.raises(ValueError, match="ZDR/no-training"):
        build_providers(
            specs,
            environ={"OPENROUTER_API_KEY": "environment-secret"},
        )


def test_unknown_provider_keys_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown provider config keys"):
        load_provider_specs(
            _write(tmp_path, {"providers": [_provider(allow_unverified=True)]})
        )


def test_unknown_top_level_keys_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="unknown router config keys"):
        load_provider_specs(
            _write(tmp_path, {"providers": [_provider()], "fallback": "random"})
        )


def test_empty_provider_list_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least one provider"):
        load_provider_specs(_write(tmp_path, {"providers": []}))


def test_malformed_config_is_rejected_without_echoing_content(tmp_path: Path) -> None:
    path = tmp_path / "litellm.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(ValueError, match="could not be read"):
        load_provider_specs(path)


def test_provider_spec_requires_explicit_terms() -> None:
    with pytest.raises(ValueError, match="zdr and no_training"):
        ProviderSpec.from_mapping(
            {
                "name": "openrouter",
                "kind": "litellm",
                "model": "openrouter/example-model",
            }
        )


def test_whitespace_api_keys_are_ignored(tmp_path: Path) -> None:
    specs = load_provider_specs(_write(tmp_path, {"providers": [_provider()]}))

    providers = build_providers(
        specs,
        environ={"OPENROUTER_API_KEY": "   "},
        byok={"openrouter": "\t "},
    )

    assert providers == ()


def test_build_router_from_config_handles_missing_and_mock_configs(tmp_path: Path) -> None:
    empty_router = build_router_from_config(environ={})
    assert empty_router.configured_providers == ()

    path = _write(
        tmp_path,
        {
            "providers": [
                {
                    "name": "mock-primary",
                    "kind": "mock",
                    "model": "mock/deterministic",
                    "zdr": True,
                    "no_training": True,
                }
            ]
        },
    )
    router = build_router_from_config(environ={"LITELLM_CONFIG_PATH": str(path)})
    assert router.configured_providers == ("mock-primary",)
