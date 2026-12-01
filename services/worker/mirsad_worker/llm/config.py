"""Load the LLM fallback chain from ``LITELLM_CONFIG_PATH`` (plan.md §12.3).

The config file is JSON so it can be validated without extra dependencies:

```json
{
  "providers": [
    {
      "name": "openrouter",
      "kind": "litellm",
      "model": "<provider/model>",
      "api_key_env": "OPENROUTER_API_KEY",
      "zdr": true,
      "no_training": true
    }
  ]
}
```

Model IDs are deliberately not defaulted here; they are TBD in plan.md §22 and
must be supplied by deployment configuration. Providers without a key are
skipped so the next entry in the deterministic fallback chain can run. A
provider that does not explicitly declare both ZDR and no-training is
rejected, never silently downgraded.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .budget import LLMBudget
from .provider import (
    ALLOWED_REASONING_EFFORTS,
    MAX_OUTPUT_TOKENS,
    LiteLLMProvider,
    LLMProvider,
    MockLLMProvider,
    ProviderTerms,
)
from .router import LLMRouter

ProviderKind = Literal["litellm", "mock"]
_ALLOWED_KEYS = frozenset(
    {
        "name",
        "kind",
        "model",
        "api_key_env",
        "api_base",
        "zdr",
        "no_training",
        "extra_body",
        "max_output_tokens",
        "reasoning_effort",
    }
)


@dataclass(frozen=True)
class ProviderSpec:
    """Validated provider entry from the router config."""

    name: str
    kind: ProviderKind
    model: str
    api_key_env: str | None
    api_base: str | None
    zdr: bool
    no_training: bool
    extra_body: Mapping[str, Any] | None
    max_output_tokens: int | None = None
    reasoning_effort: str | None = "low"

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ProviderSpec:
        unknown = set(raw) - _ALLOWED_KEYS
        if unknown:
            raise ValueError(f"unknown provider config keys: {sorted(unknown)}")

        name = raw.get("name")
        kind = raw.get("kind", "litellm")
        model = raw.get("model")
        api_key_env = raw.get("api_key_env")
        api_base = raw.get("api_base")
        zdr = raw.get("zdr")
        no_training = raw.get("no_training")
        extra_body = raw.get("extra_body")
        max_output_tokens = raw.get("max_output_tokens")
        reasoning_effort = raw.get("reasoning_effort", "low")

        if not isinstance(name, str) or not name:
            raise ValueError("provider name must be a non-empty string")
        if kind not in {"litellm", "mock"}:
            raise ValueError(f"provider {name} has an unsupported kind")
        if not isinstance(model, str) or not model:
            raise ValueError(f"provider {name} must declare a model")
        if api_key_env is not None and not isinstance(api_key_env, str):
            raise ValueError(f"provider {name} api_key_env must be a string")
        if api_base is not None and (not isinstance(api_base, str) or not api_base.strip()):
            raise ValueError(f"provider {name} api_base must be a non-empty string")
        if not isinstance(zdr, bool) or not isinstance(no_training, bool):
            raise ValueError(f"provider {name} must declare zdr and no_training")
        if extra_body is not None and not isinstance(extra_body, Mapping):
            raise ValueError(f"provider {name} extra_body must be an object")
        if max_output_tokens is not None and (
            isinstance(max_output_tokens, bool)
            or not isinstance(max_output_tokens, int)
            or not 1 <= max_output_tokens <= MAX_OUTPUT_TOKENS
        ):
            raise ValueError(
                f"provider {name} max_output_tokens must be between 1 and {MAX_OUTPUT_TOKENS}"
            )
        if reasoning_effort is not None and (
            not isinstance(reasoning_effort, str)
            or reasoning_effort not in ALLOWED_REASONING_EFFORTS
        ):
            raise ValueError(f"provider {name} has an unsupported reasoning_effort")

        return cls(
            name=name,
            kind=kind,
            model=model,
            api_key_env=api_key_env,
            api_base=api_base,
            zdr=zdr,
            no_training=no_training,
            extra_body=extra_body,
            max_output_tokens=max_output_tokens,
            reasoning_effort=reasoning_effort,
        )


def load_provider_specs(path: str | Path) -> tuple[ProviderSpec, ...]:
    """Read and validate the provider chain; fail closed on malformed config."""

    try:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("LLM router config could not be read") from exc

    if not isinstance(raw, Mapping):
        raise ValueError("LLM router config must be a JSON object")
    unknown = set(raw) - {"providers"}
    if unknown:
        raise ValueError(f"unknown router config keys: {sorted(unknown)}")
    providers = raw.get("providers")
    if not isinstance(providers, Sequence) or isinstance(providers, str | bytes):
        raise ValueError("LLM router config must contain a providers array")
    if not providers:
        raise ValueError("LLM router config must contain at least one provider")

    specs: list[ProviderSpec] = []
    for entry in providers:
        if not isinstance(entry, Mapping):
            raise ValueError("each provider entry must be an object")
        specs.append(ProviderSpec.from_mapping(entry))
    return tuple(specs)


def _is_production(app_env: str | None, environ: Mapping[str, str]) -> bool:
    raw = app_env if app_env is not None else environ.get("APP_ENV", "")
    return str(raw).strip().lower() == "production"


def build_providers(
    specs: Sequence[ProviderSpec],
    *,
    environ: Mapping[str, str] | None = None,
    byok: Mapping[str, str] | None = None,
    app_env: str | None = None,
) -> tuple[LLMProvider, ...]:
    """Build the ordered provider chain, skipping entries without credentials.

    ``byok`` keys are customer-supplied secrets. They override environment
    keys for the named provider and are never logged or persisted. When
    ``APP_ENV=production``, ``mock`` providers are strictly forbidden and at
    least one real provider with credentials is required (fail-closed).
    """

    environment = os.environ if environ is None else environ
    is_prod = _is_production(app_env, environment)
    overrides = byok or {}
    providers: list[LLMProvider] = []

    for spec in specs:
        terms = ProviderTerms(
            zero_data_retention=spec.zdr,
            no_training=spec.no_training,
        )
        terms.require_approved(spec.name)

        if spec.kind == "mock":
            if is_prod:
                raise ValueError(
                    f"MockLLMProvider ({spec.name}) is forbidden when APP_ENV=production"
                )
            providers.append(MockLLMProvider(name=spec.name, model=spec.model, app_env=app_env))
            continue

        raw_byok = overrides.get(spec.name)
        api_key = raw_byok.strip() if isinstance(raw_byok, str) else ""
        if not api_key and spec.api_key_env:
            raw_env = environment.get(spec.api_key_env)
            api_key = raw_env.strip() if isinstance(raw_env, str) else ""
        if not api_key:
            continue

        providers.append(
            LiteLLMProvider(
                name=spec.name,
                model=spec.model,
                terms=terms,
                api_key=api_key,
                api_base=spec.api_base,
                extra_body=spec.extra_body,
                max_output_tokens=spec.max_output_tokens,
                reasoning_effort=spec.reasoning_effort,
            )
        )

    if is_prod and not any(isinstance(provider, LiteLLMProvider) for provider in providers):
        raise ValueError(
            "At least one real LLM provider with valid credentials is required "
            "when APP_ENV=production"
        )

    return tuple(providers)


def build_router_from_config(
    config_path: str | Path | None = None,
    *,
    budget: LLMBudget | None = None,
    environ: Mapping[str, str] | None = None,
    byok: Mapping[str, str] | None = None,
    app_env: str | None = None,
) -> LLMRouter:
    """Build an ``LLMRouter`` from ``LITELLM_CONFIG_PATH`` or deterministic empty chain.

    Fails closed when ``APP_ENV=production`` if ``LITELLM_CONFIG_PATH`` is missing,
    declares a mock provider, or resolves zero providers with valid credentials.
    """

    resolved_budget = budget or LLMBudget()
    environment = os.environ if environ is None else environ
    is_prod = _is_production(app_env, environment)
    resolved_path = (
        config_path
        if config_path is not None
        else environment.get("LITELLM_CONFIG_PATH")
    )
    if not resolved_path or (isinstance(resolved_path, str) and not resolved_path.strip()):
        if is_prod:
            raise ValueError(
                "LITELLM_CONFIG_PATH must be configured with real LLM credentials "
                "when APP_ENV=production"
            )
        return LLMRouter(providers=(), budget=resolved_budget)

    specs = load_provider_specs(resolved_path)
    providers = build_providers(
        specs, environ=environment, byok=byok, app_env=app_env
    )
    return LLMRouter(providers=providers, budget=resolved_budget)
