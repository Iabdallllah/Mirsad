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


def test_mock_provider_is_forbidden_in_production(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(ValueError, match="forbidden when APP_ENV=production"):
        MockLLMProvider(app_env="production")

    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(ValueError, match="forbidden when APP_ENV=production"):
        MockLLMProvider()


def test_production_config_forbids_mock_missing_path_and_missing_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Missing LITELLM_CONFIG_PATH fails closed in production.
    with pytest.raises(ValueError, match="LITELLM_CONFIG_PATH"):
        build_router_from_config(environ={"APP_ENV": "production"})

    # 2. Mock provider config fails closed in production even alongside a real provider.
    mixed_path = _write(
        tmp_path,
        {
            "providers": [
                {
                    "name": "mock",
                    "kind": "mock",
                    "model": "mock/deterministic",
                    "zdr": True,
                    "no_training": True,
                },
                _provider(),
            ]
        },
    )
    with pytest.raises(ValueError, match="MockLLMProvider"):
        build_router_from_config(
            environ={
                "APP_ENV": "production",
                "LITELLM_CONFIG_PATH": str(mixed_path),
                "OPENROUTER_API_KEY": "real-key-value",
            }
        )

    # 3. Real provider config without credentials fails closed in production.
    real_path = _write(tmp_path, {"providers": [_provider()]})
    with pytest.raises(ValueError, match="real LLM provider"):
        build_router_from_config(
            environ={
                "APP_ENV": "production",
                "LITELLM_CONFIG_PATH": str(real_path),
            }
        )

    # 4. Real provider config WITH credentials succeeds in production.
    prod_router = build_router_from_config(
        environ={
            "APP_ENV": "PRODUCTION",
            "LITELLM_CONFIG_PATH": str(real_path),
            "OPENROUTER_API_KEY": "real-key-value",
        }
    )
    assert prod_router.configured_providers == ("openrouter",)

    # 5. Startup entrypoint and default router factory fail closed in production.
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("LITELLM_CONFIG_PATH", raising=False)
    from mirsad_worker.__main__ import run
    from mirsad_worker.config import WorkerSettings
    from mirsad_worker.consumer import WorkerConsumer, default_llm_router_factory

    settings = WorkerSettings(app_env="production", litellm_config_path=None, _env_file=None)  # type: ignore[call-arg]
    with pytest.raises(ValueError, match="LITELLM_CONFIG_PATH"):
        default_llm_router_factory(settings)

    with pytest.raises(ValueError, match="LITELLM_CONFIG_PATH"):
        WorkerConsumer(store=object(), settings=settings)  # type: ignore[arg-type]

    import asyncio

    with pytest.raises(ValueError, match="LITELLM_CONFIG_PATH"):
        asyncio.run(run(settings))


def test_config_loads_output_token_cap_reasoning_effort_and_openrouter_zdr(
    tmp_path: Path,
) -> None:
    path = _write(
        tmp_path,
        {
            "providers": [
                _provider(
                    max_output_tokens=900,
                    reasoning_effort="low",
                    extra_body={"provider": {"allow_fallbacks": False}},
                ),
                {
                    "name": "groq",
                    "kind": "litellm",
                    "model": "groq/qwen/qwen3.8-27b",
                    "api_key_env": "GROQ_API_KEY",
                    "zdr": True,
                    "no_training": True,
                    "max_output_tokens": 800,
                    "reasoning_effort": None,
                },
            ]
        },
    )
    specs = load_provider_specs(path)
    providers = build_providers(
        specs,
        environ={
            "OPENROUTER_API_KEY": "or-secret",
            "GROQ_API_KEY": "groq-secret",
        },
    )

    assert len(providers) == 2
    first, second = providers
    assert isinstance(first, LiteLLMProvider)
    assert isinstance(second, LiteLLMProvider)
    assert first._max_output_tokens == 900
    assert first._reasoning_effort == "low"
    assert first._extra_body == {
        "provider": {"allow_fallbacks": False, "zdr": True}
    }
    assert second._max_output_tokens == 800
    assert second._reasoning_effort is None
    assert second._extra_body is None


@pytest.mark.parametrize(
    "overrides",
    [
        {"max_output_tokens": 0},
        {"max_output_tokens": True},
        {"max_output_tokens": 10_000},
        {"reasoning_effort": "bogus"},
    ],
)
def test_invalid_output_token_cap_or_reasoning_effort_is_rejected(
    overrides: dict[str, object],
) -> None:
    with pytest.raises(ValueError):
        ProviderSpec.from_mapping(_provider(**overrides))


def test_openrouter_always_enforces_zdr_true_even_without_extra_body() -> None:
    from mirsad_worker.llm import ProviderTerms

    provider = LiteLLMProvider(
        name="openrouter",
        model="openrouter/deepseek/deepseek-chat",
        terms=ProviderTerms(zero_data_retention=True, no_training=True),
        api_key="or-key",
        extra_body={"provider": {"zdr": False, "order": ["DeepSeek"]}},
    )
    assert provider._extra_body == {
        "provider": {"zdr": True, "order": ["DeepSeek"]}
    }
