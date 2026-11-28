"""Playbook payload safety policy (plan.md §11.2; AGENTS.md §6, §14).

Every payload is checked *before* a request is dispatched. The policy is
default-deny: only the small set of deterministic, non-destructive payloads
declared in ``playbooks.checks`` is approved. Anything else is refused, even
if it does not match a known attack pattern.

The pattern list exists to report a useful refusal reason (destructive SQL,
DoS, brute force, RCE, exfiltration). It is not the security boundary; the
allowlist is.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..budget import ScanBudgetExhausted
from ..coverage import SkipReason
from ..egress import GuardedClient, GuardedResponse

MAX_PAYLOAD_LENGTH = 2_048


class PayloadLocation(str, Enum):
    QUERY = "query"
    BODY = "body"
    PATH = "path"
    HEADER = "header"


class RefusalReason(str, Enum):
    DESTRUCTIVE_SQL = "destructive_sql"
    DENIAL_OF_SERVICE = "denial_of_service"
    CREDENTIAL_BRUTE_FORCE = "credential_brute_force"
    REMOTE_CODE_EXECUTION = "remote_code_execution"
    DATA_EXFILTRATION = "data_exfiltration"
    UNAPPROVED_PAYLOAD = "unapproved_payload"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    INVALID_PAYLOAD = "invalid_payload"


@dataclass(frozen=True)
class SafetyDecision:
    allowed: bool
    reason: RefusalReason | None = None
    detail: str = ""

    @classmethod
    def allow(cls) -> SafetyDecision:
        return cls(allowed=True)

    @classmethod
    def refuse(cls, reason: RefusalReason, detail: str) -> SafetyDecision:
        return cls(allowed=False, reason=reason, detail=detail)


class UnsafePayload(ValueError):
    """Raised when a payload fails the pre-dispatch safety policy."""

    def __init__(self, decision: SafetyDecision) -> None:
        super().__init__(decision.detail or "payload refused by safety policy")
        self.decision = decision


# Exact payloads used by the deterministic playbooks. Keep this list small.
APPROVED_PAYLOADS = frozenset(
    {
        "1",
        "2",
        "mirsad",
        "mirsad-baseline",
        "'",
        '"',
        "' AND '1'='1",
        "' AND '1'='2",
        "<mirsad-xss>",
        "<mirsad-xss-2>",
    }
)

_DESTRUCTIVE_SQL = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bdrop\s+(?:table|database|schema|index|view)\b",
        r"\btruncate\s+(?:table\s+)?\w+",
        r"\bdelete\s+from\b",
        r"\balter\s+(?:table|database|schema)\b",
        r"\bupdate\s+\w+\s+set\b",
        r"\binsert\s+into\b",
        r"\bcreate\s+(?:table|database|user|role)\b",
        r"\bgrant\s+\w+\s+on\b",
        r"\brevoke\s+\w+\s+on\b",
        r"\bxp_cmdshell\b",
        r"\binto\s+(?:out|dump)file\b",
        r"\bshutdown\b",
    )
)

_DENIAL_OF_SERVICE = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bpg_sleep\s*\(",
        r"\bsleep\s*\(",
        r"\bbenchmark\s*\(",
        r"\bwaitfor\s+delay\b",
        r"\bdbms_lock\.sleep\b",
        r"\bgenerate_series\s*\(",
        r"\bwhile\s*\(\s*true\s*\)",
        r"\bfor\s*\(\s*;\s*;\s*\)",
        r"\bfork\s*bomb\b",
        r":\(\)\s*\{\s*:\|:&\s*\};:",
        r"\b(?:ddos|dos|flood|slowloris|stress(?:er)?)\b",
        r"\byes\s*\|\s*",
    )
)

_CREDENTIAL_BRUTE_FORCE = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(?:brute[- ]?force|credential stuffing|password spray)\b",
        r"\b(?:rockyou|wordlist|passlist|hydra|medusa|patator)\b",
        r"\b(?:admin|root|user)\s*[:/]\s*(?:admin|root|password|pass|123456|qwerty)\b",
        r"\b(?:password123|qwerty123|letmein)\b",
    )
)

_REMOTE_CODE_EXECUTION = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bsystem\s*\(",
        r"\bexec\s*\(",
        r"\beval\s*\(",
        r"\bpopen\s*\(",
        r"\bsubprocess\b",
        r"\bos\.system\b",
        r"\b(?:bash|sh|zsh|powershell|cmd\.exe)\s+-[ci]",
        r"\b(?:nc|ncat|netcat)\s+(?:-\w+\s+)*-e\b",
        r"\breverse\s+shell\b",
        r"\bchmod\s+\+x\b",
        r"\$\(",
        r"`[^`]{1,200}`",
        r"(?:;|&&|\|\|)\s*(?:id|whoami|uname|cat|ls|pwd|curl|wget|bash|sh|nc|ncat|python|perl|ruby|php)\b",
    )
)

_DATA_EXFILTRATION = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bunion\s+(?:all\s+)?select\b",
        r"\bselect\s+.+\s+from\b",
        r"\binformation_schema\b",
        r"\bpg_read_file\s*\(",
        r"\bload_file\s*\(",
        r"\binto\s+(?:out|dump)file\b",
        r"/etc/(?:passwd|shadow)\b",
        r"\bid_rsa\b",
        r"\baws_secret_access_key\b",
        r"\b(?:exfiltrat|dump\s+all|--dump)\b",
        r"(?:curl|wget)\s+https?://",
        r"\bcopy\s+.+\s+to\s+program\b",
    )
)


def evaluate_payload(
    payload: Any,
    *,
    method: str,
    location: PayloadLocation,
) -> SafetyDecision:
    """Return whether one payload may be dispatched. Never raises."""

    if not isinstance(payload, str):
        return SafetyDecision.refuse(
            RefusalReason.INVALID_PAYLOAD, "payload must be a string"
        )
    if not payload:
        return SafetyDecision.refuse(
            RefusalReason.INVALID_PAYLOAD, "payload cannot be empty"
        )
    if len(payload) > MAX_PAYLOAD_LENGTH:
        return SafetyDecision.refuse(
            RefusalReason.PAYLOAD_TOO_LARGE,
            f"payload exceeds {MAX_PAYLOAD_LENGTH} characters",
        )
    if any(ord(character) < 32 or ord(character) == 127 for character in payload):
        return SafetyDecision.refuse(
            RefusalReason.INVALID_PAYLOAD, "payload contains control characters"
        )
    if not isinstance(method, str) or not method.strip():
        return SafetyDecision.refuse(
            RefusalReason.INVALID_PAYLOAD, "method is required"
        )
    if not isinstance(location, PayloadLocation):
        return SafetyDecision.refuse(
            RefusalReason.INVALID_PAYLOAD, "payload location is required"
        )

    if payload in APPROVED_PAYLOADS:
        return SafetyDecision.allow()

    for reason, patterns in (
        (RefusalReason.DESTRUCTIVE_SQL, _DESTRUCTIVE_SQL),
        (RefusalReason.DENIAL_OF_SERVICE, _DENIAL_OF_SERVICE),
        (RefusalReason.CREDENTIAL_BRUTE_FORCE, _CREDENTIAL_BRUTE_FORCE),
        (RefusalReason.REMOTE_CODE_EXECUTION, _REMOTE_CODE_EXECUTION),
        (RefusalReason.DATA_EXFILTRATION, _DATA_EXFILTRATION),
    ):
        for pattern in patterns:
            if pattern.search(payload):
                return SafetyDecision.refuse(reason, pattern.pattern)

    return SafetyDecision.refuse(
        RefusalReason.UNAPPROVED_PAYLOAD,
        "payload is not in the deterministic allowlist",
    )


def require_safe_payload(
    payload: str,
    *,
    method: str,
    location: PayloadLocation,
) -> str:
    """Return the payload or raise ``UnsafePayload`` before any dispatch."""

    decision = evaluate_payload(payload, method=method, location=location)
    if not decision.allowed:
        raise UnsafePayload(decision)
    return payload


def assert_approved_playbook_payloads(payloads: tuple[str, ...]) -> None:
    """Fail fast if a playbook constant drifts outside the allowlist."""

    for payload in payloads:
        decision = evaluate_payload(payload, method="GET", location=PayloadLocation.QUERY)
        if not decision.allowed:
            raise AssertionError(f"playbook payload is not approved: {payload!r}")


class PayloadRefused(RuntimeError):
    """A refused payload was never sent; the scan records the refusal."""

    def __init__(self, decision: SafetyDecision) -> None:
        super().__init__(decision.detail or "payload refused")
        self.decision = decision


class SafeRequester:
    """Single dispatch point that enforces payload safety and budgets.

    All playbook traffic goes through this wrapper. It validates query and
    body values (not just explicitly-declared payloads), so a check cannot
    accidentally send a destructive value by building a URL directly.
    """

    def __init__(
        self,
        client: GuardedClient,
        *,
        on_request: Any = None,
        on_refusal: Any = None,
        can_request: Any = None,
        budget_reason: Any = None,
    ) -> None:
        self._client = client
        self._on_request = on_request
        self._on_refusal = on_refusal
        self._can_request = can_request
        self._budget_reason = budget_reason

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: str | bytes | None = None,
        payloads: tuple[tuple[str, PayloadLocation], ...] = (),
    ) -> GuardedResponse:
        for value, location in payloads:
            self._check(value, method=method, location=location)
        for value in _url_values(url):
            self._check(value, method=method, location=PayloadLocation.QUERY)
        if content is not None:
            for value in _body_values(content, headers or {}):
                self._check(value, method=method, location=PayloadLocation.BODY)
        _check_headers(headers or {})

        if self._can_request is not None and not self._can_request():
            reason = (
                self._budget_reason()
                if self._budget_reason is not None
                else SkipReason.REQUEST_BUDGET_EXHAUSTED
            )
            raise ScanBudgetExhausted(reason)

        response = await self._client.request(
            method, url, headers=headers, content=content
        )
        if self._on_request is not None:
            self._on_request()
        return response

    def _check(self, value: str, *, method: str, location: PayloadLocation) -> None:
        decision = evaluate_payload(value, method=method, location=location)
        if decision.allowed:
            return
        if self._on_refusal is not None:
            self._on_refusal(decision.reason)
        raise PayloadRefused(decision)


def _url_values(url: str) -> tuple[str, ...]:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return ()
    return tuple(value for _name, value in parse_qsl(parsed.query, keep_blank_values=True))


def _body_values(content: str | bytes, headers: dict[str, str]) -> tuple[str, ...]:
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8")
        except UnicodeDecodeError:
            return ()
    else:
        text = content

    content_type = ""
    for name, value in headers.items():
        if name.lower() == "content-type":
            content_type = value.split(";", 1)[0].strip().lower()
            break

    if content_type == "application/json":
        import json

        try:
            decoded = json.loads(text)
        except ValueError:
            return ()
        return tuple(_json_string_values(decoded))
    if content_type in {"application/x-www-form-urlencoded", ""}:
        return tuple(
            value for _name, value in parse_qsl(text, keep_blank_values=True)
        )
    return ()


def _json_string_values(value: Any) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, dict):
        collected: list[str] = []
        for item in value.values():
            collected.extend(_json_string_values(item))
        return tuple(collected)
    if isinstance(value, list):
        collected = []
        for item in value:
            collected.extend(_json_string_values(item))
        return tuple(collected)
    return ()


def _check_headers(headers: dict[str, str]) -> None:
    for name, value in headers.items():
        if any(character in name for character in ("\r", "\n", ":")):
            raise UnsafePayload(
                SafetyDecision.refuse(
                    RefusalReason.INVALID_PAYLOAD, "invalid header name"
                )
            )
        if "\r" in value or "\n" in value:
            raise UnsafePayload(
                SafetyDecision.refuse(
                    RefusalReason.INVALID_PAYLOAD, "invalid header value"
                )
            )
