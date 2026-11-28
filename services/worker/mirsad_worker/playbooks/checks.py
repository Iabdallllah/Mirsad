"""Deterministic detection logic for the Phase 1 playbooks.

These functions are pure: they receive already-fetched, already-sanitized
data and return signals. They never perform network access and never log a
response body. The engine is responsible for turning signals into findings
and for keeping raw traffic out of storage.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Any

from ..findings import Severity
from ..sanitizer import sanitize_text

SQLI_ERROR_PAYLOAD = "'"
SQLI_DOUBLE_QUOTE_PAYLOAD = '"'
SQLI_TRUE_PAYLOAD = "' AND '1'='1"
SQLI_FALSE_PAYLOAD = "' AND '1'='2"
XSS_PAYLOAD = "<mirsad-xss>"
XSS_CONFIRM_PAYLOAD = "<mirsad-xss-2>"
BOLA_ID_A = "1"
BOLA_ID_B = "2"
BASELINE_VALUE = "1"
BASELINE_TEXT = "mirsad-baseline"

PLAYBOOK_PAYLOADS = (
    BASELINE_VALUE,
    BASELINE_TEXT,
    SQLI_ERROR_PAYLOAD,
    SQLI_DOUBLE_QUOTE_PAYLOAD,
    SQLI_TRUE_PAYLOAD,
    SQLI_FALSE_PAYLOAD,
    XSS_PAYLOAD,
    XSS_CONFIRM_PAYLOAD,
    BOLA_ID_A,
    BOLA_ID_B,
)

SQL_ERROR_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "mysql",
        re.compile(
            r"you have an error in your sql syntax|mysql_(?:fetch|query|num_rows)|"
            r"mysqli_|sqlstate\[",
            re.IGNORECASE,
        ),
    ),
    (
        "postgresql",
        re.compile(
            r"postgresql.{0,40}error|pg_query|unterminated quoted string|"
            r"syntax error at or near",
            re.IGNORECASE,
        ),
    ),
    ("oracle", re.compile(r"ORA-\d{5}|oracle.{0,40}error", re.IGNORECASE)),
    (
        "sqlite",
        re.compile(
            r"sqlite3?\.|sqlite error|unrecognized token|no such table",
            re.IGNORECASE,
        ),
    ),
    (
        "mssql",
        re.compile(
            r"microsoft sql server|odbc sql server|unclosed quotation mark",
            re.IGNORECASE,
        ),
    ),
    (
        "generic",
        re.compile(
            r"sql syntax|database error|sequelize|sqlalchemy\.exc|jdbc|odbc",
            re.IGNORECASE,
        ),
    ),
)

_LOGIN_MARKERS = re.compile(
    r"sign in|log in|login|unauthorized|forbidden|access denied|authentication required",
    re.IGNORECASE,
)
_ERROR_KEYS = frozenset(
    {"error", "errors", "message", "detail", "details", "status", "code", "timestamp", "path"}
)
_ENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]{1,64}=")
_VERSION = re.compile(r"\d+\.\d+")
_DIRECTORY_LISTING = re.compile(
    r"<title>\s*index of /|directory listing for", re.IGNORECASE
)

MAX_COMPARE_CHARS = 12_000


@dataclass(frozen=True)
class HeaderIssue:
    key: str
    severity: Severity
    title: str
    description: str
    impact: str
    owasp_category: str = "A05:2021 - Security Misconfiguration"


@dataclass(frozen=True)
class DebugSignature:
    name: str
    severity: Severity
    title: str
    description: str
    impact: str
    detail: str
    owasp_category: str = "A05:2021 - Security Misconfiguration"


@dataclass(frozen=True)
class DebugProbe:
    path: str
    name: str
    severity: Severity
    title: str
    description: str
    impact: str


DEBUG_PROBES: tuple[DebugProbe, ...] = (
    DebugProbe(
        path="/.env",
        name="env_file",
        severity=Severity.CRITICAL,
        title="Exposed environment file",
        description="The target returned a valid .env key/value document.",
        impact="Environment secrets may be readable by an unauthenticated visitor.",
    ),
    DebugProbe(
        path="/.git/config",
        name="git_config",
        severity=Severity.HIGH,
        title="Exposed Git configuration",
        description="The target served its Git repository configuration.",
        impact="Source-control metadata may expose repository structure and remotes.",
    ),
    DebugProbe(
        path="/.git/HEAD",
        name="git_head",
        severity=Severity.MEDIUM,
        title="Exposed Git metadata",
        description="The target served a Git HEAD reference.",
        impact="Source-control metadata may expose repository structure.",
    ),
    DebugProbe(
        path="/actuator/env",
        name="actuator_env",
        severity=Severity.HIGH,
        title="Exposed Actuator environment",
        description="The target exposed a Spring Boot Actuator environment document.",
        impact="Configuration properties and secrets may be readable.",
    ),
    DebugProbe(
        path="/actuator",
        name="actuator_index",
        severity=Severity.LOW,
        title="Exposed Actuator index",
        description="The target exposed the Spring Boot Actuator endpoint index.",
        impact="Management endpoints may reveal configuration and runtime details.",
    ),
    DebugProbe(
        path="/debug/vars",
        name="debug_vars",
        severity=Severity.MEDIUM,
        title="Exposed Go debug variables",
        description="The target exposed Go runtime debug variables.",
        impact="Runtime configuration and memory details may be readable.",
    ),
    DebugProbe(
        path="/server-status",
        name="apache_status",
        severity=Severity.MEDIUM,
        title="Exposed server status",
        description="The target exposed the Apache server-status page.",
        impact="Active requests and internal host details may be readable.",
    ),
    DebugProbe(
        path="/phpinfo.php",
        name="phpinfo",
        severity=Severity.MEDIUM,
        title="Exposed PHP information",
        description="The target exposed a phpinfo() page.",
        impact="PHP configuration, paths, and modules may be readable.",
    ),
    DebugProbe(
        path="/metrics",
        name="metrics",
        severity=Severity.LOW,
        title="Exposed metrics endpoint",
        description="The target exposed a Prometheus-style metrics endpoint.",
        impact="Operational details may be readable without authentication.",
    ),
    DebugProbe(
        path="/debug",
        name="debug_page",
        severity=Severity.MEDIUM,
        title="Exposed debug interface",
        description="The target exposed a framework debug interface.",
        impact="Debug pages can reveal stack traces, configuration, and source paths.",
    ),
)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def normalize_for_comparison(value: str, *, payloads: tuple[str, ...] = ()) -> str:
    """Collapse volatile whitespace and mask reflected payloads."""

    text = value[:MAX_COMPARE_CHARS]
    for payload in payloads:
        if payload:
            text = text.replace(payload, "{payload}")
    return re.sub(r"\s+", " ", text).strip()


def body_similarity(
    first: str,
    second: str,
    *,
    payloads: tuple[str, ...] = (),
) -> float:
    left = normalize_for_comparison(first, payloads=payloads)
    right = normalize_for_comparison(second, payloads=payloads)
    if not left and not right:
        return 1.0
    if not left or not right:
        return 0.0
    return SequenceMatcher(None, left, right, autojunk=False).ratio()


def find_sql_error(text: str) -> str | None:
    """Return the database signature name, or ``None``."""

    sample = text[:MAX_COMPARE_CHARS]
    for name, pattern in SQL_ERROR_SIGNATURES:
        if pattern.search(sample):
            return name
    return None


def count_reflection(text: str, payload: str) -> int:
    if not payload:
        return 0
    return text.count(payload)


def is_html_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type in {"text/html", "application/xhtml+xml"}


def is_json_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or media_type.endswith("+json")


def looks_like_object_response(text: str, content_type: str | None) -> bool:
    if is_json_content_type(content_type):
        try:
            decoded = json.loads(text[:MAX_COMPARE_CHARS])
        except ValueError:
            return False
        if isinstance(decoded, dict):
            if not decoded:
                return False
            keys = {str(key).lower() for key in decoded}
            return not keys.issubset(_ERROR_KEYS)
        return isinstance(decoded, list) and bool(decoded)
    if is_html_content_type(content_type):
        sample = text[:MAX_COMPARE_CHARS]
        return len(sample) > 200 and _LOGIN_MARKERS.search(sample) is None
    return False


def detect_directory_listing(text: str) -> bool:
    return bool(_DIRECTORY_LISTING.search(text[:MAX_COMPARE_CHARS]))


def analyze_security_headers(
    headers: tuple[tuple[str, str], ...],
    *,
    scheme: str,
    is_html: bool,
    request_origin: str | None = None,
) -> tuple[HeaderIssue, ...]:
    """Return deterministic misconfiguration signals for one response."""

    grouped: dict[str, list[str]] = {}
    for name, value in headers:
        grouped.setdefault(name.lower(), []).append(value)

    def first(name: str) -> str | None:
        values = grouped.get(name)
        return values[0] if values else None

    issues: list[HeaderIssue] = []

    if first("x-content-type-options") != "nosniff":
        issues.append(
            HeaderIssue(
                key="x-content-type-options",
                severity=Severity.LOW,
                title="Missing X-Content-Type-Options header",
                description="The response does not set X-Content-Type-Options: nosniff.",
                impact="Browsers may MIME-sniff a response and execute unexpected content.",
            )
        )

    if scheme == "https" and first("strict-transport-security") is None:
        issues.append(
            HeaderIssue(
                key="strict-transport-security",
                severity=Severity.MEDIUM,
                title="Missing HSTS header",
                description="The HTTPS response does not set Strict-Transport-Security.",
                impact="A network attacker may downgrade future visits to plain HTTP.",
            )
        )

    if is_html:
        csp = " ".join(grouped.get("content-security-policy", []))
        if not csp:
            issues.append(
                HeaderIssue(
                    key="content-security-policy",
                    severity=Severity.MEDIUM,
                    title="Missing Content-Security-Policy header",
                    description="The HTML response does not set a Content-Security-Policy.",
                    impact="Injected scripts are more likely to execute in a visitor's browser.",
                )
            )
        if first("x-frame-options") is None and "frame-ancestors" not in csp.lower():
            issues.append(
                HeaderIssue(
                    key="x-frame-options",
                    severity=Severity.MEDIUM,
                    title="Missing clickjacking protection",
                    description=(
                        "The HTML response sets neither X-Frame-Options nor a CSP "
                        "frame-ancestors directive."
                    ),
                    impact="The page may be framed by another site to trick users.",
                )
            )

    server = first("server")
    if server and _VERSION.search(server):
        issues.append(
            HeaderIssue(
                key="server",
                severity=Severity.LOW,
                title="Server version disclosed",
                description="The Server header includes a version number.",
                impact="Version disclosure helps an attacker select known exploits.",
            )
        )

    powered_by = first("x-powered-by")
    if powered_by:
        issues.append(
            HeaderIssue(
                key="x-powered-by",
                severity=Severity.LOW,
                title="Technology stack disclosed",
                description="The X-Powered-By header discloses the application stack.",
                impact="Stack disclosure helps an attacker select known exploits.",
            )
        )

    for version_header in ("x-aspnet-version", "x-aspnetmvc-version"):
        if first(version_header):
            issues.append(
                HeaderIssue(
                    key=version_header,
                    severity=Severity.LOW,
                    title="Framework version disclosed",
                    description=f"The {version_header} header discloses a framework version.",
                    impact="Version disclosure helps an attacker select known exploits.",
                )
            )

    allow_origin = first("access-control-allow-origin")
    allow_credentials = (first("access-control-allow-credentials") or "").lower() == "true"
    if allow_credentials and allow_origin in {"*", request_origin} and allow_origin:
        issues.append(
            HeaderIssue(
                key="access-control-allow-origin",
                severity=Severity.HIGH,
                title="Permissive CORS with credentials",
                description=(
                    "The response allows credentialed cross-origin requests from "
                    "an untrusted origin."
                ),
                impact="A malicious site may read authenticated responses.",
                owasp_category="A01:2021 - Broken Access Control",
            )
        )

    cookie_issues: list[str] = []
    for cookie in grouped.get("set-cookie", []):
        attributes = {part.strip().lower() for part in cookie.split(";")[1:]}
        if "httponly" not in attributes:
            cookie_issues.append("HttpOnly")
        if scheme == "https" and "secure" not in attributes:
            cookie_issues.append("Secure")
        if (
            any(part.startswith("samesite=none") for part in attributes)
            and "secure" not in attributes
        ):
            cookie_issues.append("SameSite=None without Secure")
    if cookie_issues:
        missing = ", ".join(sorted(set(cookie_issues)))
        issues.append(
            HeaderIssue(
                key="set-cookie",
                severity=Severity.MEDIUM,
                title="Insecure cookie attributes",
                description=f"One or more cookies are missing: {missing}.",
                impact="Cookies may be exposed to script access, plaintext, or cross-site use.",
            )
        )

    return tuple(issues)


def detect_debug_signature(
    path: str,
    *,
    status_code: int,
    content_type: str | None,
    text: str,
) -> tuple[DebugSignature | None, int]:
    """Match an exposed debug/secret endpoint without retaining its body.

    Returns the signature and a count of structural matches (for ``.env`` the
    number of key/value lines). The response body is never returned.
    """

    if status_code != 200:
        return None, 0

    probe = next((item for item in DEBUG_PROBES if item.path == path), None)
    if probe is None:
        return None, 0

    sample = text[:MAX_COMPARE_CHARS]
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    matched = 0

    if probe.name == "env_file":
        if media_type not in {"text/plain", "application/octet-stream", ""}:
            return None, 0
        lines = [
            line.strip()
            for line in sample.splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        ]
        matched = sum(1 for line in lines if _ENV_LINE.match(line))
        if matched < 2:
            return None, 0
        detail = f"{matched} key/value lines"
    elif probe.name == "git_config":
        if "[core]" not in sample.lower() or "repositoryformatversion" not in sample.lower():
            return None, 0
        matched = 2
        detail = "git config markers"
    elif probe.name == "git_head":
        if not sample.lstrip().startswith("ref: refs/"):
            return None, 0
        matched = 1
        detail = "git head reference"
    elif probe.name == "actuator_env":
        if "propertysources" not in sample.lower():
            return None, 0
        matched = 1
        detail = "propertySources"
    elif probe.name == "actuator_index":
        if "_links" not in sample or "self" not in sample:
            return None, 0
        matched = 1
        detail = "_links"
    elif probe.name == "debug_vars":
        if "memstats" not in sample.lower() or "cmdline" not in sample.lower():
            return None, 0
        matched = 2
        detail = "runtime debug keys"
    elif probe.name == "apache_status":
        if "apache server status" not in sample.lower():
            return None, 0
        matched = 1
        detail = "server-status markers"
    elif probe.name == "phpinfo":
        if "php version" not in sample.lower() or "phpinfo" not in sample.lower():
            return None, 0
        matched = 2
        detail = "phpinfo markers"
    elif probe.name == "metrics":
        if "# help" not in sample.lower() or "# type" not in sample.lower():
            return None, 0
        matched = 2
        detail = "prometheus markers"
    elif probe.name == "debug_page":
        lowered = sample.lower()
        if not any(
            marker in lowered
            for marker in ("werkzeug debugger", "whoops", "symfony profiler", "django debug")
        ):
            return None, 0
        matched = 1
        detail = "framework debugger markers"
    else:
        return None, 0

    return (
        DebugSignature(
            name=probe.name,
            severity=probe.severity,
            title=probe.title,
            description=probe.description,
            impact=probe.impact,
            detail=detail,
        ),
        matched,
    )


def sanitized_excerpt(text: str, *, limit: int = 400) -> str:
    """Return a short sanitized excerpt; used only for non-secret signals."""

    return sanitize_text(text[:limit])


def evidence_hash(value: Mapping[str, Any]) -> str:
    serialized = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return sha256_text(serialized)
