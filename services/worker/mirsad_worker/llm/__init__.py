"""Provider-agnostic LLM routing with hard per-scan caps (plan.md §11.3).

The worker never talks to a model provider directly. Callers build an
``LLMRequest`` from sanitized, explicitly untrusted target data, then hand it
to ``LLMRouter``. The router enforces the per-scan call, token, and wall-clock
caps before every attempt, records token/cost telemetry, and falls back through
an ordered provider chain deterministically.

Only providers that declare zero data retention and no training on customer
data are accepted (AGENTS.md §8, plan.md §11.3). The mock provider is fully
offline and is the default in tests and CI.
"""

from __future__ import annotations

from .budget import (
    LLMBudget,
    LLMBudgetExhausted,
    LLMBudgetSnapshot,
    LLMCapReason,
    LLMUsage,
)
from .config import ProviderSpec, build_providers, build_router_from_config, load_provider_specs
from .provider import (
    LiteLLMProvider,
    LLMCompletion,
    LLMProvider,
    LLMProviderError,
    LLMRequest,
    MockLLMProvider,
    ProviderTerms,
)
from .router import (
    LLMResponseFormatError,
    LLMResult,
    LLMRouter,
    LLMTelemetry,
    LLMUnavailable,
)
from .schemas import TriageDecision, TriageResponse

__all__ = [
    "LLMBudget",
    "LLMBudgetExhausted",
    "LLMBudgetSnapshot",
    "LLMCapReason",
    "LLMCompletion",
    "LLMProvider",
    "LLMProviderError",
    "LLMRequest",
    "LLMResponseFormatError",
    "LLMResult",
    "LLMRouter",
    "LLMTelemetry",
    "LLMUnavailable",
    "LLMUsage",
    "LiteLLMProvider",
    "MockLLMProvider",
    "ProviderSpec",
    "ProviderTerms",
    "TriageDecision",
    "TriageResponse",
    "build_providers",
    "build_router_from_config",
    "load_provider_specs",
]
