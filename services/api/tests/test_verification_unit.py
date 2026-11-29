"""Unit tests for domain normalization, DNS TXT parsing, and SSRF-safe well-known checks."""

from __future__ import annotations

import struct
from collections.abc import Sequence

import pytest

from app.errors import ApiError
from app.verification import (
    GuardedWellKnownFetcher,
    VerificationSsrfError,
    assert_public_ip,
    normalize_domain_name,
    parse_dns_txt_response,
    verify_domain_ownership,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("app.example.com", "app.example.com"),
        ("  HTTPS://App.Example.COM/login?next=/home  ", "app.example.com"),
        ("http://staging.example.co.uk/api", "staging.example.co.uk"),
        ("example.com.", "example.com"),
    ],
)
def test_normalize_domain_name_accepts_public_dns(raw: str, expected: str) -> None:
    assert normalize_domain_name(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "localhost",
        "api.localhost",
        "metadata.google.internal",
        "127.0.0.1",
        "::1",
        "2130706433",
        "0x7f000001",
        "app.nip.io",
        "evil.sslip.io",
        "app.example.com:8443",
        "https://user:pass@app.example.com/",
        "ftp://app.example.com",
        "intranet",
        "café.example.com",
    ],
)
def test_normalize_domain_name_rejects_unsafe_inputs(raw: str) -> None:
    with pytest.raises(ApiError) as exc:
        normalize_domain_name(raw)
    assert exc.value.status_code == 422
    assert exc.value.code == "INVALID_DOMAIN"


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "172.16.0.1",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
    ],
)
def test_assert_public_ip_blocks_internal_addresses(address: str) -> None:
    with pytest.raises(VerificationSsrfError) as exc:
        assert_public_ip(address)
    assert exc.value.code == "ssrf_blocked"


def test_assert_public_ip_allows_public_ip() -> None:
    assert str(assert_public_ip("93.184.216.34")) == "93.184.216.34"


def _build_synthetic_txt_packet(
    *,
    txid: int,
    qname: str,
    txt_chunks: list[bytes],
    rcode: int = 0,
    truncated: bool = False,
) -> bytes:
    flags = 0x8180 | (0x0200 if truncated else 0) | (rcode & 0x0F)
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
    question = labels + struct.pack("!HH", 16, 1)
    if rcode != 0:
        header = struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0)
        return header + question

    rdata = b"".join(bytes([len(chunk)]) + chunk for chunk in txt_chunks)
    # Use a DNS compression pointer (0xC00C) back to offset 12 (the question name).
    answer = struct.pack("!HHHIH", 0xC00C, 16, 1, 60, len(rdata)) + rdata
    header = struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0)
    return header + question + answer


def test_parse_dns_txt_response_handles_compression_and_multichunk() -> None:
    packet = _build_synthetic_txt_packet(
        txid=0x1234,
        qname="_mirsad-challenge.app.example.com",
        txt_chunks=[b"mirsad-verify=", b"tok_abc123"],
    )
    truncated, records = parse_dns_txt_response(packet, 0x1234)
    assert truncated is False
    assert records == ["mirsad-verify=tok_abc123"]


def test_parse_dns_txt_response_nxdomain_returns_empty() -> None:
    packet = _build_synthetic_txt_packet(
        txid=0xABCD,
        qname="_mirsad-challenge.app.example.com",
        txt_chunks=[],
        rcode=3,
    )
    truncated, records = parse_dns_txt_response(packet, 0xABCD)
    assert truncated is False
    assert records == []


class _FakeDnsResolver:
    def __init__(self, records: Sequence[str] | Exception) -> None:
        self._records = records

    async def resolve_txt(self, qname: str) -> Sequence[str]:
        assert qname.startswith("_mirsad-challenge.")
        if isinstance(self._records, Exception):
            raise self._records
        return self._records


class _FakeWellKnownFetcher:
    def __init__(self, result: tuple[int, str] | Exception) -> None:
        self._result = result

    async def fetch_verify_file(self, domain_name: str) -> tuple[int, str]:
        if isinstance(self._result, Exception):
            raise self._result
        return self._result


async def test_verify_domain_ownership_dns_txt_outcomes() -> None:
    ok = await verify_domain_ownership(
        domain_name="app.example.com",
        method="dns_txt",
        expected_token="secret-challenge-token",
        dns_resolver=_FakeDnsResolver(["v=spf1", "mirsad-verify=secret-challenge-token"]),
        well_known_fetcher=_FakeWellKnownFetcher((404, "")),
    )
    assert ok.verified is True
    assert ok.failure_reason is None
    assert ok.proof_hash is not None

    missing = await verify_domain_ownership(
        domain_name="app.example.com",
        method="dns_txt",
        expected_token="secret-challenge-token",
        dns_resolver=_FakeDnsResolver([]),
        well_known_fetcher=_FakeWellKnownFetcher((404, "")),
    )
    assert missing.verified is False
    assert missing.failure_reason == "dns_txt_not_found"

    mismatch = await verify_domain_ownership(
        domain_name="app.example.com",
        method="dns_txt",
        expected_token="secret-challenge-token",
        dns_resolver=_FakeDnsResolver(["mirsad-verify=wrong-token"]),
        well_known_fetcher=_FakeWellKnownFetcher((404, "")),
    )
    assert mismatch.verified is False
    assert mismatch.failure_reason == "dns_txt_mismatch"

    lookup_fail = await verify_domain_ownership(
        domain_name="app.example.com",
        method="dns_txt",
        expected_token="secret-challenge-token",
        dns_resolver=_FakeDnsResolver(RuntimeError("timeout")),
        well_known_fetcher=_FakeWellKnownFetcher((404, "")),
    )
    assert lookup_fail.verified is False
    assert lookup_fail.failure_reason == "dns_lookup_failed"


async def test_verify_domain_ownership_well_known_outcomes() -> None:
    ok = await verify_domain_ownership(
        domain_name="app.example.com",
        method="well_known_file",
        expected_token="tok-123",
        dns_resolver=_FakeDnsResolver([]),
        well_known_fetcher=_FakeWellKnownFetcher((200, "# comment\nmirsad-verify=tok-123\n")),
    )
    assert ok.verified is True
    assert ok.failure_reason is None

    not_found = await verify_domain_ownership(
        domain_name="app.example.com",
        method="well_known_file",
        expected_token="tok-123",
        dns_resolver=_FakeDnsResolver([]),
        well_known_fetcher=_FakeWellKnownFetcher((404, "not found")),
    )
    assert not_found.verified is False
    assert not_found.failure_reason == "file_not_found"

    mismatch = await verify_domain_ownership(
        domain_name="app.example.com",
        method="well_known_file",
        expected_token="tok-123",
        dns_resolver=_FakeDnsResolver([]),
        well_known_fetcher=_FakeWellKnownFetcher((200, "mirsad-verify=other")),
    )
    assert mismatch.verified is False
    assert mismatch.failure_reason == "file_content_mismatch"


async def test_guarded_well_known_fetcher_blocks_private_dns_ssrf() -> None:
    async def private_resolver(host: str, port: int) -> Sequence[str]:
        return ("127.0.0.1",)

    fetcher = GuardedWellKnownFetcher(resolver=private_resolver)
    with pytest.raises(VerificationSsrfError) as exc:
        await fetcher.fetch_verify_file("app.example.com")
    assert exc.value.code == "ssrf_blocked"

    async def metadata_resolver(host: str, port: int) -> Sequence[str]:
        return ("169.254.169.254",)

    meta_fetcher = GuardedWellKnownFetcher(resolver=metadata_resolver)
    with pytest.raises(VerificationSsrfError) as exc2:
        await meta_fetcher.fetch_verify_file("app.example.com")
    assert exc2.value.code == "ssrf_blocked"
