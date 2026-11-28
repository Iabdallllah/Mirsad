"""Deterministic extraction of endpoints from HTML, JavaScript, sitemaps, and OpenAPI.

Every parser is pure: it performs no network access and never stores a raw
response. The crawler is responsible for fetching bytes and for the egress
guard; these functions only turn untrusted text into same-host candidates.
"""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit

from .models import (
    DEFAULT_PARAM_VALUE,
    DestructivePath,
    HtmlExtraction,
    ManualExtraction,
    RawLink,
    SitemapDocument,
)

MAX_PATH_LENGTH = 8_192
MAX_JS_CANDIDATE_LENGTH = 2_048

_STATIC_SUFFIXES = frozenset(
    {
        ".7z",
        ".avi",
        ".bmp",
        ".css",
        ".csv",
        ".dmg",
        ".doc",
        ".docx",
        ".eot",
        ".exe",
        ".gif",
        ".gz",
        ".ico",
        ".iso",
        ".jpeg",
        ".jpg",
        ".js",
        ".map",
        ".m4a",
        ".mov",
        ".mp3",
        ".mp4",
        ".mpeg",
        ".otf",
        ".pdf",
        ".png",
        ".ppt",
        ".pptx",
        ".rar",
        ".svg",
        ".tar",
        ".tgz",
        ".ttf",
        ".txt",
        ".wav",
        ".webm",
        ".webp",
        ".woff",
        ".woff2",
        ".xls",
        ".xlsx",
        ".xml",
        ".zip",
    }
)

_DISCOVERY_FILES = frozenset(
    {
        "/favicon.ico",
        "/openapi.json",
        "/robots.txt",
        "/sitemap.xml",
        "/sitemap_index.xml",
        "/swagger.json",
    }
)

_DESTRUCTIVE_ALWAYS = frozenset(
    {
        "approve",
        "cancel",
        "checkout",
        "deactivate",
        "delete",
        "destroy",
        "disable",
        "drop",
        "logout",
        "pay",
        "payment",
        "purchase",
        "purge",
        "reject",
        "remove",
        "reset",
        "revoke",
        "sign-out",
        "signout",
        "suspend",
        "transfer",
        "truncate",
        "unsubscribe",
        "wipe",
        "withdraw",
    }
)

_DESTRUCTIVE_MUTATING = frozenset(
    {
        "add",
        "change",
        "create",
        "deploy",
        "edit",
        "grant",
        "import",
        "invite",
        "kill",
        "migrate",
        "modify",
        "restart",
        "save",
        "send",
        "set",
        "shutdown",
        "submit",
        "terminate",
        "update",
        "upload",
        "write",
    }
)

_METHOD_RE = re.compile(
    r"^(?P<method>GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(?P<url>\S+)$",
    re.IGNORECASE,
)
_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\$\{[^}]*\}|\{\{[^}]*\}\}")
_PATH_PARAM_RE = re.compile(r"\{([^{}]+)\}")
_QUOTED_RE = re.compile(r"""(?P<quote>["'`])(?P<value>[^"'`\r\n]{1,2048})(?P=quote)""")
_FETCH_RE = re.compile(
    r"""\bfetch\s*\(\s*(?P<quote>["'`])(?P<value>[^"'`]+)(?P=quote)""",
    re.IGNORECASE,
)
_AXIOS_RE = re.compile(
    r"""\baxios\s*\.\s*(?P<method>get|post|put|patch|delete)\s*\(\s*"""
    r"""(?P<quote>["'`])(?P<value>[^"'`]+)(?P=quote)""",
    re.IGNORECASE,
)
_XHR_RE = re.compile(
    r"""\.open\s*\(\s*(?P<q1>["'])(?P<method>GET|POST|PUT|PATCH|DELETE)(?P=q1)\s*,\s*"""
    r"""(?P<q2>["'])(?P<value>[^"']+)(?P=q2)""",
    re.IGNORECASE,
)
_META_REFRESH_RE = re.compile(r"^\s*\d+\s*;\s*url\s*=\s*(?P<url>.+)$", re.IGNORECASE)
_ENCODED_CONTROL = re.compile(r"%(?:00|0a|0d|5c)", re.IGNORECASE)


@dataclass
class _FormState:
    action: str
    method: str
    content_type: str
    fields: list[str] = field(default_factory=list)


class _LinkParser(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self._base_url = base_url
        self._effective_base = base_url
        self._links: list[RawLink] = []
        self._script_urls: list[str] = []
        self._inline_scripts: list[str] = []
        self._form: _FormState | None = None
        self._in_script = False
        self._script_buffer: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        attributes = {name.lower(): value for name, value in attrs}
        lowered = tag.lower()

        if lowered == "base" and attributes.get("href"):
            resolved = urljoin(self._effective_base, attributes["href"] or "")
            if resolved:
                self._effective_base = resolved
            return

        if lowered in {"a", "area", "iframe", "frame", "link"}:
            href = attributes.get("href") or attributes.get("src")
            if href:
                self._add_link(href, method="GET", source="html")
            return

        if lowered == "script":
            src = attributes.get("src")
            if src:
                script_url = _resolve_script_url(self._effective_base, src)
                if script_url is not None:
                    self._script_urls.append(script_url)
            else:
                self._in_script = True
                self._script_buffer = []
            return

        if lowered == "meta" and (attributes.get("http-equiv") or "").lower() == "refresh":
            content = attributes.get("content") or ""
            match = _META_REFRESH_RE.match(content)
            if match:
                target = match.group("url").strip().strip("'\"")
                self._add_link(target, method="GET", source="html")
            return

        if lowered == "form":
            self._close_form()
            action = attributes.get("action") or self._effective_base
            method = (attributes.get("method") or "GET").upper()
            if method not in {"GET", "POST", "PUT", "PATCH"}:
                method = "GET"
            content_type = (attributes.get("enctype") or "").lower()
            if not content_type:
                content_type = "application/x-www-form-urlencoded"
            self._form = _FormState(
                action=action,
                method=method,
                content_type=content_type,
            )
            return

        if self._form is not None and lowered in {"input", "textarea", "select", "button"}:
            name = attributes.get("name")
            if name:
                self._form.fields.append(name)

    def handle_startendtag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() == "script":
            self._in_script = False

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered == "script" and self._in_script:
            text = "".join(self._script_buffer).strip()
            if text:
                self._inline_scripts.append(text)
            self._in_script = False
            self._script_buffer = []
        elif lowered == "form":
            self._close_form()

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_buffer.append(data)

    def result(self) -> HtmlExtraction:
        self._close_form()
        return HtmlExtraction(
            links=tuple(self._links),
            script_urls=tuple(dict.fromkeys(self._script_urls)),
            inline_scripts=tuple(self._inline_scripts),
        )

    def _close_form(self) -> None:
        form = self._form
        self._form = None
        if form is None:
            return
        fields = tuple(sorted(set(form.fields)))
        if form.method == "GET":
            link = normalize_same_host_link(
                self._effective_base,
                form.action,
                method="GET",
                source="html",
                extra_query_params=fields,
                content_type=form.content_type,
            )
        else:
            link = normalize_same_host_link(
                self._effective_base,
                form.action,
                method=form.method,
                source="html",
                extra_body_params=fields,
                content_type=form.content_type,
            )
        if link is not None:
            self._links.append(link)

    def _add_link(self, raw: str, *, method: str, source: str) -> None:
        link = normalize_same_host_link(
            self._effective_base,
            raw,
            method=method,
            source=source,
        )
        if link is not None:
            self._links.append(link)


def extract_links_from_html(html: str, base_url: str) -> HtmlExtraction:
    """Extract links, forms, external scripts, and inline scripts from HTML."""

    parser = _LinkParser(base_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        # HTMLParser is deliberately forgiving; a malformed document must not
        # abort recon. Return whatever was collected before the error.
        pass
    return parser.result()


def extract_links_from_javascript(
    javascript: str,
    base_url: str,
    *,
    source: str = "javascript",
) -> tuple[RawLink, ...]:
    """Extract likely same-host API paths from a JavaScript bundle."""

    candidates: list[tuple[str, str]] = []
    for match in _FETCH_RE.finditer(javascript):
        candidates.append(("GET", match.group("value")))
    for match in _AXIOS_RE.finditer(javascript):
        candidates.append((match.group("method").upper(), match.group("value")))
    for match in _XHR_RE.finditer(javascript):
        candidates.append((match.group("method").upper(), match.group("value")))
    for match in _QUOTED_RE.finditer(javascript):
        candidates.append(("GET", match.group("value")))

    links: list[RawLink] = []
    seen_urls: set[str] = set()
    for method, raw in candidates:
        value = _TEMPLATE_PLACEHOLDER_RE.sub(DEFAULT_PARAM_VALUE, raw).strip()
        if not _looks_like_endpoint(value):
            continue
        if value in seen_urls:
            continue
        seen_urls.add(value)
        link = normalize_same_host_link(
            base_url,
            value,
            method=method,
            source=source,
            root_relative=True,
        )
        if link is not None:
            links.append(link)
    return tuple(links)


def parse_sitemap(xml_text: str) -> SitemapDocument:
    """Parse a sitemap or sitemap index without expanding XML entities."""

    lowered = xml_text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise ValueError("sitemap XML entity declarations are not allowed")

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError("sitemap XML is invalid") from exc

    is_index = root.tag.lower().endswith("sitemapindex")
    locations: list[str] = []
    for element in root.iter():
        if element.tag.lower().endswith("loc") and element.text:
            value = element.text.strip()
            if value:
                locations.append(value)
    return SitemapDocument(is_index=is_index, locations=tuple(locations))


def parse_openapi_json(text: str) -> Mapping[str, Any]:
    """Parse an OpenAPI/Swagger JSON document or raise ``ValueError``."""

    try:
        parsed = json.loads(text)
    except (TypeError, ValueError) as exc:
        raise ValueError("OpenAPI document is not valid JSON") from exc
    if not isinstance(parsed, Mapping):
        raise ValueError("OpenAPI document must be a JSON object")
    if "openapi" not in parsed and "swagger" not in parsed:
        raise ValueError("JSON document is not OpenAPI or Swagger")
    return parsed


def extract_openapi_endpoints(
    document: Mapping[str, Any],
    base_url: str,
) -> tuple[RawLink, ...]:
    """Turn an OpenAPI 3.x or Swagger 2.0 document into endpoint candidates."""

    paths = document.get("paths")
    if not isinstance(paths, Mapping):
        raise ValueError("OpenAPI document has no paths object")

    server_path = _openapi_server_path(document, base_url)
    links: list[RawLink] = []

    for raw_path in sorted(paths):
        if not isinstance(raw_path, str) or not raw_path.startswith("/"):
            continue
        path_item = paths[raw_path]
        if not isinstance(path_item, Mapping):
            continue

        path_parameters = _parameter_list(path_item.get("parameters"))
        for method in ("get", "put", "post", "delete", "options", "head", "patch", "trace"):
            operation = path_item.get(method)
            if not isinstance(operation, Mapping):
                continue

            parameters = _merge_parameters(
                path_parameters, _parameter_list(operation.get("parameters"))
            )
            query_params = tuple(
                sorted(
                    {
                        str(parameter["name"])
                        for parameter in parameters
                        if parameter.get("in") == "query" and parameter.get("name")
                    }
                )
            )
            path_param_names = tuple(
                str(parameter["name"])
                for parameter in parameters
                if parameter.get("in") == "path" and parameter.get("name")
            )
            content_type, body_params = _openapi_body(operation, parameters)

            template_path = f"{server_path}{raw_path}"
            concrete_path, positions = _concrete_path(template_path)
            if not concrete_path.startswith("/"):
                concrete_path = f"/{concrete_path}"

            link = normalize_same_host_link(
                base_url,
                concrete_path,
                method=method.upper(),
                source="openapi",
                extra_query_params=query_params,
                extra_body_params=body_params,
                content_type=content_type,
                path_param_names=path_param_names,
                path_param_positions=positions,
            )
            if link is not None:
                links.append(link)

    return tuple(links)


def parse_manual_endpoints(
    entries: Sequence[str],
    base_url: str,
) -> ManualExtraction:
    """Parse manual fallback input such as ``GET /api/users`` or ``/health``."""

    links: list[RawLink] = []
    invalid = 0
    for raw_entry in entries:
        entry = raw_entry.strip()
        if not entry or entry.startswith("#"):
            continue
        method = "GET"
        url = entry
        match = _METHOD_RE.match(entry)
        if match is not None:
            method = match.group("method").upper()
            url = match.group("url")
        link = normalize_same_host_link(
            base_url,
            url,
            method=method,
            source="manual",
            root_relative=True,
        )
        if link is None:
            invalid += 1
            continue
        links.append(link)
    return ManualExtraction(links=tuple(links), invalid_count=invalid)


def normalize_same_host_link(
    base_url: str,
    raw: str,
    *,
    method: str,
    source: str,
    extra_query_params: Sequence[str] = (),
    extra_body_params: Sequence[str] = (),
    content_type: str | None = None,
    path_param_names: Sequence[str] = (),
    path_param_positions: Sequence[int] = (),
    root_relative: bool = False,
) -> RawLink | None:
    """Resolve, validate, and normalize one candidate URL.

    Query values are discarded; only parameter names are retained. The caller
    may pass additional parameter names from a form or an OpenAPI operation.
    """

    if not isinstance(raw, str):
        return None
    value = raw.strip()
    if not value or len(value) > MAX_PATH_LENGTH:
        return None
    if value.lower().startswith(
        ("data:", "file:", "ftp:", "javascript:", "mailto:", "tel:", "blob:")
    ):
        return None

    base = urlsplit(base_url)
    base_host = _normalized_host(base.hostname)
    if base_host is None:
        return None

    if root_relative and not value.startswith(("/", "./", "../", "http://", "https://")):
        value = f"/{value}"

    try:
        joined = urljoin(base_url, value)
        parsed = urlsplit(joined)
    except ValueError:
        return None

    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return None
    host = _normalized_host(parsed.hostname)
    if host is None or host != base_host:
        return None

    if "@" in parsed.netloc or "\\" in parsed.netloc:
        return None
    if "%" in parsed.netloc:
        return None

    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and port not in {80, 443}:
        return None

    path = parsed.path or "/"
    if len(path) > MAX_PATH_LENGTH:
        return None
    if "\\" in path or _has_control_characters(path):
        return None
    if _ENCODED_CONTROL.search(path):
        return None
    decoded_path = unquote(path)
    if any(segment == ".." for segment in decoded_path.split("/")):
        return None

    parsed_query_names = {
        name
        for name, _value in parse_qsl(parsed.query, keep_blank_values=True)
        if name
    }
    query_params = tuple(sorted(parsed_query_names | set(extra_query_params)))
    body_params = tuple(sorted(set(extra_body_params)))
    query = urlencode([(name, DEFAULT_PARAM_VALUE) for name in query_params])
    default_port = 80 if scheme == "http" else 443
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    normalized_url = f"{scheme}://{netloc}{path}"
    if query:
        normalized_url = f"{normalized_url}?{query}"

    return RawLink(
        method=method.upper(),
        url=normalized_url,
        source=source,
        query_params=query_params,
        body_params=body_params,
        content_type=content_type,
        path_param_names=tuple(path_param_names),
        path_param_positions=tuple(path_param_positions),
    )


def is_static_asset(path: str) -> bool:
    lowered = path.lower().split("?", 1)[0]
    for suffix in _STATIC_SUFFIXES:
        if lowered.endswith(suffix):
            return True
    return False


def is_discovery_file(path: str) -> bool:
    lowered = path.lower().split("?", 1)[0]
    return lowered in _DISCOVERY_FILES


def classify_destructive_path(path: str) -> DestructivePath:
    """Classify a path before any active request is dispatched."""

    lowered = unquote(path).lower()
    segments = [segment for segment in lowered.split("/") if segment]
    parts: set[str] = set()
    for segment in segments:
        parts.add(segment)
        parts.update(part for part in re.split(r"[-_.]", segment) if part)

    if parts & _DESTRUCTIVE_ALWAYS:
        return DestructivePath.ALWAYS
    if parts & _DESTRUCTIVE_MUTATING:
        return DestructivePath.MUTATING
    return DestructivePath.NONE


def _resolve_script_url(base_url: str, raw: str) -> str | None:
    link = normalize_same_host_link(
        base_url,
        raw,
        method="GET",
        source="script",
        root_relative=False,
    )
    return link.url if link is not None else None


def _normalized_host(host: str | None) -> str | None:
    if not host:
        return None
    return host.lower().rstrip(".")


def _has_control_characters(value: str) -> bool:
    return any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value)


def _looks_like_endpoint(value: str) -> bool:
    if not value or len(value) > MAX_JS_CANDIDATE_LENGTH:
        return False
    if any(char in value for char in (" ", "\t", "\n", "\r", "<", ">", "{", "}", "\\")):
        return False
    if value.lower().startswith(
        ("data:", "file:", "ftp:", "javascript:", "mailto:", "tel:", "blob:")
    ):
        return False
    if is_static_asset(value):
        return False
    if "node_modules" in value or value.endswith(".map"):
        return False
    if value.startswith(("/", "./", "../", "http://", "https://")):
        return True
    return any(marker in value for marker in ("/api/", "/v1/", "/v2/", "/graphql"))


def _openapi_server_path(document: Mapping[str, Any], base_url: str) -> str:
    servers = document.get("servers")
    if isinstance(servers, list) and servers:
        first = servers[0]
        if isinstance(first, Mapping):
            url = first.get("url")
            if isinstance(url, str) and url:
                if url.startswith(("http://", "https://")):
                    parsed = urlsplit(url)
                    if _normalized_host(parsed.hostname) == _normalized_host(
                        urlsplit(base_url).hostname
                    ):
                        return parsed.path.rstrip("/")
                    return ""
                stripped = url.strip("/")
                return f"/{stripped}" if stripped else ""

    base_path = document.get("basePath")
    if isinstance(base_path, str) and base_path.startswith("/"):
        return base_path.rstrip("/")
    return ""


def _parameter_list(value: Any) -> tuple[Mapping[str, Any], ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item for item in value if isinstance(item, Mapping))


def _merge_parameters(
    first: Sequence[Mapping[str, Any]],
    second: Sequence[Mapping[str, Any]],
) -> tuple[Mapping[str, Any], ...]:
    merged: dict[tuple[str, str], Mapping[str, Any]] = {}
    for parameter in (*first, *second):
        name = parameter.get("name")
        location = parameter.get("in")
        if isinstance(name, str) and isinstance(location, str):
            merged[(location, name)] = parameter
    return tuple(merged[key] for key in sorted(merged))


def _openapi_body(
    operation: Mapping[str, Any],
    parameters: Sequence[Mapping[str, Any]],
) -> tuple[str | None, tuple[str, ...]]:
    request_body = operation.get("requestBody")
    if isinstance(request_body, Mapping):
        content = request_body.get("content")
        if isinstance(content, Mapping):
            media_by_type: dict[str, Mapping[str, Any]] = {}
            for raw_type, media in content.items():
                if isinstance(raw_type, str) and isinstance(media, Mapping):
                    media_by_type[raw_type.split(";", 1)[0].strip().lower()] = media
            for media_type in (
                "application/json",
                "application/x-www-form-urlencoded",
                "multipart/form-data",
            ):
                media = media_by_type.get(media_type)
                if media is not None:
                    return media_type, _schema_properties(media.get("schema"))

    for parameter in parameters:
        if parameter.get("in") == "body":
            return "application/json", _schema_properties(parameter.get("schema"))
        if parameter.get("in") == "formData":
            names = {
                str(item["name"])
                for item in parameters
                if item.get("in") == "formData" and item.get("name")
            }
            return "application/x-www-form-urlencoded", tuple(sorted(names))

    return None, ()


def _schema_properties(schema: Any) -> tuple[str, ...]:
    if not isinstance(schema, Mapping):
        return ()
    if "$ref" in schema:
        return ()
    properties = schema.get("properties")
    if not isinstance(properties, Mapping):
        return ()
    return tuple(sorted(str(name) for name in properties))


def _concrete_path(template_path: str) -> tuple[str, tuple[int, ...]]:
    segments = [segment for segment in template_path.split("/") if segment]
    positions: list[int] = []
    concrete_segments: list[str] = []
    for index, segment in enumerate(segments):
        if _PATH_PARAM_RE.search(segment):
            positions.append(index)
            concrete_segments.append(_PATH_PARAM_RE.sub(DEFAULT_PARAM_VALUE, segment))
        else:
            concrete_segments.append(segment)
    concrete = "/" + "/".join(concrete_segments) if concrete_segments else "/"
    return concrete, tuple(positions)
