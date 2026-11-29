"""Domain normalization, DNS TXT verification, and SSRF-safe well-known file checks.

Mirrors the worker egress guard's hostname and IP-safety rules (plan.md §14.1)
so an attacker can never register an internal/IP target or trick the API into
making an SSRF request to localhost/metadata via ``/.well-known/verify.txt``.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import re
import secrets
import socket
import struct
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from app.errors import ApiError

VerificationMethod = Literal["dns_txt", "well_known_file"]

_CHALLENGE_PREFIX = "_mirsad-challenge"
_VERIFY_PREFIX = "mirsad-verify="
_WELL_KNOWN_PATH = "/.well-known/verify.txt"
_MAX_WELL_KNOWN_BYTES = 4096
_MAX_VERIFY_REDIRECTS = 2
_VERIFY_TIMEOUT_SEC = 5.0

_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NUMERIC_PART = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_MAX_HOST_LENGTH = 253

_BLOCKED_HOSTNAMES = frozenset(
    {
        "instance-data",
        "instance-data.ec2.internal",
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.azure.internal",
        "metadata.google.internal",
        "metadata.goog",
    }
)

_BLOCKED_DYNAMIC_DNS_SUFFIXES = (
    "lvh.me",
    "localtest.me",
    "nip.io",
    "sslip.io",
    "traefik.me",
    "xip.io",
)

_BLOCKED_IPV4_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
    )
)

_BLOCKED_IPV6_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "::/128",
        "::1/128",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class VerificationSsrfError(RuntimeError):
    """Raised when a verification target resolves to a blocked/internal address."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def normalize_domain_name(raw: str) -> str:
    """Normalize and strictly validate a public DNS domain name."""

    if not isinstance(raw, str):
        raise ApiError(422, "INVALID_DOMAIN", "Domain name must be a string.")
    candidate = raw.strip()
    if not candidate:
        raise ApiError(422, "INVALID_DOMAIN", "Domain name is required.")

    if any(ord(char) < 33 or ord(char) == 127 for char in candidate):
        raise ApiError(422, "INVALID_DOMAIN", "Domain name contains whitespace or control chars.")

    if "://" in candidate:
        try:
            parsed = urlsplit(candidate)
        except ValueError as exc:
            raise ApiError(422, "INVALID_DOMAIN", "Domain URL is malformed.") from exc
        if parsed.scheme.lower() not in {"http", "https"}:
            raise ApiError(422, "INVALID_DOMAIN", "Only http or https URLs can be normalized.")
        if (
            not parsed.netloc
            or "@" in parsed.netloc
            or "%" in parsed.netloc
            or "\\" in parsed.netloc
        ):
            raise ApiError(422, "INVALID_DOMAIN", "Domain authority is invalid.")
        try:
            explicit_port = parsed.port
            hostname = parsed.hostname
        except ValueError as exc:
            raise ApiError(422, "INVALID_DOMAIN", "Domain host or port is malformed.") from exc
        if explicit_port is not None:
            raise ApiError(422, "INVALID_DOMAIN", "Domain must not include a port number.")
        if hostname is None:
            raise ApiError(422, "INVALID_DOMAIN", "Domain host is missing.")
        host_raw = hostname
    else:
        if any(char in candidate for char in ("\\", "@", "#", "?", "%", "[", "]", ":")):
            raise ApiError(422, "INVALID_DOMAIN", "Domain contains forbidden characters.")
        host_raw = candidate.split("/", 1)[0]

    if host_raw.endswith("."):
        host_raw = host_raw[:-1]
    if not host_raw or not host_raw.isascii():
        raise ApiError(
            422,
            "INVALID_DOMAIN",
            "Domain must be a valid ASCII/punycode DNS hostname.",
        )

    if _looks_like_ip_literal(host_raw):
        raise ApiError(422, "INVALID_DOMAIN", "IP addresses are not allowed; provide a DNS domain.")

    host = host_raw.lower()
    if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost"):
        raise ApiError(422, "INVALID_DOMAIN", "Local or metadata hostnames are not allowed.")

    for suffix in _BLOCKED_DYNAMIC_DNS_SUFFIXES:
        if host == suffix or host.endswith(f".{suffix}"):
            raise ApiError(422, "INVALID_DOMAIN", "Wildcard DNS hostnames are not allowed.")

    if len(host) > _MAX_HOST_LENGTH:
        raise ApiError(422, "INVALID_DOMAIN", "Domain name exceeds maximum length.")

    labels = host.split(".")
    if len(labels) < 2:
        raise ApiError(422, "INVALID_DOMAIN", "Domain must be a fully-qualified DNS name.")

    for label in labels:
        if not _HOST_LABEL.fullmatch(label):
            raise ApiError(422, "INVALID_DOMAIN", "Domain contains an invalid DNS label.")

    return host


def _looks_like_ip_literal(host: str) -> bool:
    if ":" in host:
        return True
    parts = host.split(".")
    return bool(parts) and all(_NUMERIC_PART.fullmatch(part) for part in parts)


def _is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    if isinstance(ip, ipaddress.IPv4Address):
        return any(ip in network for network in _BLOCKED_IPV4_NETWORKS)
    return any(ip in network for network in _BLOCKED_IPV6_NETWORKS)


def assert_public_ip(address: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Reject non-public, loopback, link-local, metadata, or reserved IPs."""

    if not address or "%" in address:
        raise VerificationSsrfError("ssrf_blocked", "Resolved address is empty or scoped.")
    try:
        ip = ipaddress.ip_address(address)
    except ValueError as exc:
        raise VerificationSsrfError("domain_unreachable", "DNS returned a non-IP address.") from exc

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        if _is_blocked_ip(ip.ipv4_mapped):
            raise VerificationSsrfError(
                "ssrf_blocked", "Verification host resolved to a private or reserved address."
            )
        return ip

    if _is_blocked_ip(ip):
        raise VerificationSsrfError(
            "ssrf_blocked", "Verification host resolved to a private or reserved address."
        )
    return ip


def generate_verification_token() -> str:
    return secrets.token_urlsafe(24)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def challenge_record_name(domain_name: str) -> str:
    return f"{_CHALLENGE_PREFIX}.{domain_name}"


def challenge_record_value(token: str) -> str:
    return f"{_VERIFY_PREFIX}{token}"


def well_known_url(domain_name: str) -> str:
    return f"https://{domain_name}{_WELL_KNOWN_PATH}"


class DnsTxtResolver(Protocol):
    async def resolve_txt(self, qname: str) -> Sequence[str]: ...


class WellKnownFetcher(Protocol):
    async def fetch_verify_file(self, domain_name: str) -> tuple[int, str]: ...


class DnsLookupError(RuntimeError):
    """Raised when the DNS lookup itself failed (timeout/network/SERVFAIL)."""


# ---------------------------------------------------------------------------
# Pure-Python RFC 1035 async DNS TXT client (zero extra dependencies)
# ---------------------------------------------------------------------------
def _encode_dns_txt_query(qname: str, txid: int) -> bytes:
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    labels = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in qname.rstrip(".").split(".")
    )
    question = labels + b"\x00" + struct.pack("!HH", 16, 1)  # QTYPE=TXT (16), QCLASS=IN (1)
    return header + question


def _skip_dns_name(packet: bytes, offset: int) -> int:
    seen: set[int] = set()
    while offset < len(packet):
        if offset in seen:
            raise DnsLookupError("DNS compression pointer loop")
        seen.add(offset)
        length = packet[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            if offset + 1 >= len(packet):
                raise DnsLookupError("Truncated DNS compression pointer")
            return offset + 2
        offset += 1 + length
    raise DnsLookupError("Truncated DNS name")


def parse_dns_txt_response(packet: bytes, expected_txid: int) -> tuple[bool, list[str]]:
    """Parse an RFC 1035 DNS TXT response. Returns ``(truncated, txt_records)``."""

    if len(packet) < 12:
        raise DnsLookupError("Truncated DNS header")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise DnsLookupError("Mismatched DNS transaction ID")
    rcode = flags & 0x0F
    if rcode == 3:  # NXDOMAIN
        return False, []
    if rcode != 0:
        raise DnsLookupError(f"DNS server returned error rcode={rcode}")

    truncated = bool(flags & 0x0200)
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(packet, offset)
        offset += 4
        if offset > len(packet):
            raise DnsLookupError("Truncated DNS question section")

    records: list[str] = []
    for _ in range(ancount):
        offset = _skip_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise DnsLookupError("Truncated DNS resource record")
        rtype, rclass, _, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        if offset + rdlength > len(packet):
            raise DnsLookupError("Truncated DNS RDATA")
        rdata = packet[offset : offset + rdlength]
        offset += rdlength
        if rtype == 16 and rclass == 1:
            pos = 0
            chunks: list[str] = []
            while pos < len(rdata):
                seg_len = rdata[pos]
                pos += 1
                if pos + seg_len > len(rdata):
                    raise DnsLookupError("Malformed DNS TXT segment")
                chunks.append(rdata[pos : pos + seg_len].decode("utf-8", errors="replace"))
                pos += seg_len
            records.append("".join(chunks))

    return truncated, records


def _system_nameservers() -> list[str]:
    nameservers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped or stripped.startswith(("#", ";")):
                    continue
                parts = stripped.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    nameservers.append(parts[1])
    except OSError:
        pass
    return nameservers or ["127.0.0.1"]


def _query_txt_sync(qname: str, nameserver: str, timeout: float) -> list[str]:
    txid = secrets.randbits(16)
    query = _encode_dns_txt_query(qname, txid)
    family = socket.AF_INET6 if ":" in nameserver else socket.AF_INET

    with socket.socket(family, socket.SOCK_DGRAM) as udp_sock:
        udp_sock.settimeout(timeout)
        udp_sock.sendto(query, (nameserver, 53))
        response, _ = udp_sock.recvfrom(4096)

    truncated, records = parse_dns_txt_response(response, txid)
    if not truncated:
        return records

    with socket.socket(family, socket.SOCK_STREAM) as tcp_sock:
        tcp_sock.settimeout(timeout)
        tcp_sock.connect((nameserver, 53))
        tcp_sock.sendall(struct.pack("!H", len(query)) + query)
        length_bytes = _recv_exact(tcp_sock, 2)
        (resp_len,) = struct.unpack("!H", length_bytes)
        tcp_resp = _recv_exact(tcp_sock, resp_len)
    _, tcp_records = parse_dns_txt_response(tcp_resp, txid)
    return tcp_records


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise DnsLookupError("DNS TCP connection closed prematurely")
        buf.extend(chunk)
    return bytes(buf)


class SystemDnsTxtResolver:
    """Async RFC 1035 DNS TXT resolver reading system resolvers."""

    def __init__(self, *, nameservers: Sequence[str] | None = None, timeout: float = 3.0) -> None:
        self._nameservers = list(nameservers) if nameservers is not None else None
        self._timeout = timeout

    async def resolve_txt(self, qname: str) -> Sequence[str]:
        servers = self._nameservers if self._nameservers is not None else _system_nameservers()
        last_error: Exception | None = None
        for server in servers:
            try:
                return await asyncio.to_thread(_query_txt_sync, qname, server, self._timeout)
            except Exception as exc:  # noqa: BLE001
                last_error = exc
        raise DnsLookupError("DNS TXT query failed") from last_error


# ---------------------------------------------------------------------------
# SSRF-safe well-known verifier (pre-connect DNS + pinned IP connect)
# ---------------------------------------------------------------------------
AddressResolver = Callable[[str, int], Awaitable[Sequence[str]]]


async def _system_address_resolver(host: str, port: int) -> Sequence[str]:
    infos = await asyncio.to_thread(socket.getaddrinfo, host, port, 0, socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        addr = info[4][0]
        if isinstance(addr, str) and addr not in addresses:
            addresses.append(addr)
    return addresses


class _VerificationNetworkBackend(httpcore.AsyncNetworkBackend):
    def __init__(self, expected_host: str, resolver: AddressResolver) -> None:
        self._expected_host = expected_host
        self._resolver = resolver
        self._inner = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if host.lower() != self._expected_host or port != 443:
            raise VerificationSsrfError(
                "ssrf_blocked", "Blocked unexpected verification destination."
            )
        answers = await self._resolver(host, port)
        vetted = [str(assert_public_ip(ans)) for ans in answers]
        if not vetted:
            raise VerificationSsrfError("domain_unreachable", "DNS returned no addresses.")
        last_exc: Exception | None = None
        for addr in vetted:
            try:
                return await self._inner.connect_tcp(
                    addr, port, timeout, local_address, socket_options
                )
            except VerificationSsrfError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
        raise VerificationSsrfError(
            "domain_unreachable", "Could not connect to domain."
        ) from last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Iterable[httpcore.SOCKET_OPTION] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise VerificationSsrfError("ssrf_blocked", "Unix sockets are blocked.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


class GuardedWellKnownFetcher:
    """Fetches ``https://<domain>/.well-known/verify.txt`` with SSRF/redirect guards."""

    def __init__(self, *, resolver: AddressResolver | None = None) -> None:
        self._resolver = resolver or _system_address_resolver

    async def fetch_verify_file(self, domain_name: str) -> tuple[int, str]:
        normalized = normalize_domain_name(domain_name)
        pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(trust_env=False),
            network_backend=_VerificationNetworkBackend(normalized, self._resolver),
            max_connections=2,
            http1=True,
            http2=False,
            retries=0,
        )
        try:
            current_url = well_known_url(normalized)
            for _hop in range(_MAX_VERIFY_REDIRECTS + 1):
                parsed = urlsplit(current_url)
                if parsed.scheme.lower() != "https":
                    raise VerificationSsrfError(
                        "redirect_blocked", "HTTPS-to-HTTP redirect downgrade is blocked."
                    )
                host = (parsed.hostname or "").lower()
                port = parsed.port or 443
                if host != normalized or port != 443:
                    raise VerificationSsrfError(
                        "redirect_blocked", "Cross-domain or non-443 redirect is blocked."
                    )
                answers = await self._resolver(host, port)
                if not answers:
                    raise VerificationSsrfError("domain_unreachable", "DNS returned no addresses.")
                for ans in answers:
                    assert_public_ip(ans)

                raw_path = parsed.path or "/"
                if parsed.query:
                    raw_path = f"{raw_path}?{parsed.query}"
                core_req = httpcore.Request(
                    method=b"GET",
                    url=httpcore.URL(
                        scheme=b"https",
                        host=host.encode("ascii"),
                        port=443,
                        target=raw_path.encode("ascii"),
                    ),
                    headers=[
                        (b"host", host.encode("ascii")),
                        (b"user-agent", b"Mirsad-Verifier/0.1"),
                        (b"accept-encoding", b"identity"),
                    ],
                    extensions={
                        "timeout": {
                            "connect": _VERIFY_TIMEOUT_SEC,
                            "read": _VERIFY_TIMEOUT_SEC,
                        }
                    },
                )
                try:
                    resp = await pool.handle_async_request(core_req)
                except VerificationSsrfError:
                    raise
                except Exception as exc:  # noqa: BLE001
                    raise VerificationSsrfError(
                        "domain_unreachable", "Domain unreachable."
                    ) from exc

                body_bytes = bytearray()
                try:
                    async for chunk in resp.aiter_stream():
                        remaining = _MAX_WELL_KNOWN_BYTES - len(body_bytes)
                        if remaining <= 0:
                            break
                        body_bytes.extend(chunk[:remaining])
                finally:
                    await resp.aclose()

                if resp.status not in _REDIRECT_STATUSES:
                    return resp.status, body_bytes.decode("utf-8", errors="replace")

                location = None
                for h_name, h_val in resp.headers:
                    if h_name.lower() == b"location":
                        location = h_val.decode("latin-1")
                        break
                if not location:
                    return resp.status, ""
                current_url = urljoin(current_url, location)

            raise VerificationSsrfError("redirect_blocked", "Too many verification redirects.")
        finally:
            await pool.aclose()


@dataclass(frozen=True)
class VerificationCheckResult:
    verified: bool
    failure_reason: str | None
    proof_hash: str | None


async def verify_domain_ownership(
    *,
    domain_name: str,
    method: VerificationMethod,
    expected_token: str,
    dns_resolver: DnsTxtResolver,
    well_known_fetcher: WellKnownFetcher,
) -> VerificationCheckResult:
    """Check DNS TXT or /.well-known/verify.txt against the expected token."""

    expected_value = challenge_record_value(expected_token)
    expected_hash = sha256_hex(expected_value)

    if method == "dns_txt":
        qname = challenge_record_name(domain_name)
        try:
            records = await dns_resolver.resolve_txt(qname)
        except Exception:  # noqa: BLE001
            return VerificationCheckResult(
                verified=False,
                failure_reason="dns_lookup_failed",
                proof_hash=None,
            )

        cleaned = [rec.strip() for rec in records if rec and rec.strip()]
        if not cleaned:
            return VerificationCheckResult(
                verified=False,
                failure_reason="dns_txt_not_found",
                proof_hash=None,
            )

        for candidate in cleaned:
            if hmac.compare_digest(sha256_hex(candidate), expected_hash) and hmac.compare_digest(
                candidate, expected_value
            ):
                return VerificationCheckResult(
                    verified=True,
                    failure_reason=None,
                    proof_hash=sha256_hex(candidate),
                )

        return VerificationCheckResult(
            verified=False,
            failure_reason="dns_txt_mismatch",
            proof_hash=sha256_hex(cleaned[0]),
        )

    # well_known_file
    try:
        status_code, body = await well_known_fetcher.fetch_verify_file(domain_name)
    except VerificationSsrfError as exc:
        return VerificationCheckResult(
            verified=False,
            failure_reason=exc.code,
            proof_hash=None,
        )
    except Exception:  # noqa: BLE001
        return VerificationCheckResult(
            verified=False,
            failure_reason="domain_unreachable",
            proof_hash=None,
        )

    if status_code == 404:
        return VerificationCheckResult(
            verified=False,
            failure_reason="file_not_found",
            proof_hash=None,
        )
    if status_code != 200:
        return VerificationCheckResult(
            verified=False,
            failure_reason="domain_unreachable",
            proof_hash=None,
        )

    lines = [line.strip() for line in body.splitlines() if line.strip()]
    if not lines:
        return VerificationCheckResult(
            verified=False,
            failure_reason="file_content_mismatch",
            proof_hash=None,
        )

    for line in lines:
        if hmac.compare_digest(sha256_hex(line), expected_hash) and hmac.compare_digest(
            line, expected_value
        ):
            return VerificationCheckResult(
                verified=True,
                failure_reason=None,
                proof_hash=sha256_hex(line),
            )

    return VerificationCheckResult(
        verified=False,
        failure_reason="file_content_mismatch",
        proof_hash=sha256_hex(lines[0]),
    )


def extract_client_ip(raw_host: str | None) -> str | None:
    """Validate an IP string for Postgres ``inet`` storage."""

    if not raw_host:
        return None
    try:
        return str(ipaddress.ip_address(raw_host.strip()))
    except ValueError:
        return None


def default_dns_resolver() -> DnsTxtResolver:
    return SystemDnsTxtResolver()


def default_well_known_fetcher() -> WellKnownFetcher:
    return GuardedWellKnownFetcher()


def serialize_audit_metadata(metadata: dict[str, Any]) -> dict[str, Any]:
    return dict(metadata)
