"""Phase 1 Golden Benchmark suite: Python (FastAPI) and Node/TS (Express).

Validates the Phase 1 exit gates offline using ``MockLLMProvider`` and
``GuardedClient`` with isolated test transports (no production localhost
bypass and no live LLM API keys):

- Critical/High Recall >= 80% across planted OWASP Web & API Top 10 vulns
- False-positive rate < 5% (measured both per-finding and per-scan)
- 100% fingerprint stability across repeated runs
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest

from mirsad_worker.agents import PHASE_SEQUENCE, RedAgent, RedAgentResult
from mirsad_worker.egress import (
    EgressGuard,
    EgressPolicy,
    GuardedClient,
    ScanMode,
    TargetEnvironment,
    VerifiedTarget,
)
from mirsad_worker.findings import Severity
from mirsad_worker.llm import LLMBudget, LLMRequest, LLMRouter, MockLLMProvider

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "fixtures" / "seeds" / "golden_manifest.json"
FASTAPI_APP_PATH = (
    REPO_ROOT / "fixtures" / "vulnerable-apps" / "python-fastapi" / "app.py"
)
EXPRESS_DIR = REPO_ROOT / "fixtures" / "vulnerable-apps" / "node-express"
EXPRESS_SERVER_JS = EXPRESS_DIR / "dist" / "server.js"

DOMAIN = "app.example.com"
PUBLIC_IP = "93.184.216.34"
PYTHON_DOMAIN_ID = "aaaaaaaa-1111-2222-3333-444444444444"
EXPRESS_DOMAIN_ID = "bbbbbbbb-1111-2222-3333-444444444444"


def _load_manifest() -> dict[str, Any]:
    raw: dict[str, Any] = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    return raw


def _load_fastapi_factory() -> Callable[..., Any]:
    spec = importlib.util.spec_from_file_location("mirsad_golden_fastapi", FASTAPI_APP_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    factory: Callable[..., Any] = module.create_app
    return factory


async def _public_resolver(host: str, port: int) -> tuple[str, ...]:
    return (PUBLIC_IP,)


async def _no_sleep(seconds: float) -> None:
    return None


def _make_guard() -> EgressGuard:
    policy = EgressPolicy(
        target=VerifiedTarget(
            domain=DOMAIN,
            environment=TargetEnvironment.STAGING,
            ownership_verified=True,
            consent_granted=True,
        ),
        mode=ScanMode.SAFE,
    )
    return EgressGuard(
        policy,
        resolver=_public_resolver,
        clock=lambda: 0.0,
        sleeper=_no_sleep,
    )


def _deterministic_triage_responder(request: LLMRequest) -> dict[str, object]:
    envelope = json.loads(request.payload_json)
    findings = envelope["data"]["findings"]
    decisions = []
    for finding in findings:
        severity = finding["severity"]
        priority = 1 if severity == "critical" else (2 if severity == "high" else 3)
        decisions.append(
            {
                "finding_id": finding["finding_id"],
                "priority": priority,
                "rationale": f"Golden deterministic {finding['vuln_type']} observation.",
                "recommended_action": "patch_now" if priority <= 2 else "manual_review",
            }
        )
    return {
        "decisions": decisions,
        "summary": f"Triaged {len(decisions)} finding(s).",
    }


def _make_router() -> LLMRouter:
    provider = MockLLMProvider([_deterministic_triage_responder], cost_usd=0.0)
    return LLMRouter(providers=[provider], budget=LLMBudget(max_seconds=None))


@asynccontextmanager
async def _fastapi_client(*, hardened: bool = False) -> AsyncIterator[GuardedClient]:
    create_app = _load_fastapi_factory()
    app = create_app(hardened=hardened)
    asgi_transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=asgi_transport,
        trust_env=False,
        timeout=10.0,
    ) as asgi_client:

        async def sender(request: httpx.Request) -> httpx.Response:
            response = await asgi_client.request(
                request.method,
                str(request.url),
                headers=dict(request.headers),
                content=request.content,
            )
            return httpx.Response(
                status_code=response.status_code,
                headers=response.headers,
                content=response.content,
                request=request,
            )

        yield GuardedClient(_make_guard(), sender)


class _ExpressProcess:
    def __init__(self, *, hardened: bool) -> None:
        if not EXPRESS_SERVER_JS.exists():
            raise RuntimeError(
                f"Express fixture is not built at {EXPRESS_SERVER_JS}; "
                "run `npm ci && npm run build` inside fixtures/vulnerable-apps/node-express."
            )
        node_bin = shutil.which("node")
        if node_bin is None:
            raise RuntimeError("node executable not found on PATH for Express fixture")
        env = {
            "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
            "PORT": "0",
        }
        if hardened:
            env["FIXTURE_HARDENED"] = "1"
        self._proc = subprocess.Popen(
            [node_bin, str(EXPRESS_SERVER_JS)],
            cwd=str(EXPRESS_DIR),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self._proc.stdout is not None
        line = self._proc.stdout.readline().strip()
        if not line.startswith("LISTENING "):
            stderr = self._proc.stderr.read() if self._proc.stderr else ""
            self.stop()
            raise RuntimeError(f"Express fixture failed to start: {line!r} {stderr!r}")
        self.port = int(line.split(" ", 1)[1])

    def stop(self) -> None:
        if self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                self._proc.wait(timeout=5)


@pytest.fixture(scope="module")
def express_ports() -> Iterator[tuple[int, int]]:
    vulnerable = _ExpressProcess(hardened=False)
    hardened = _ExpressProcess(hardened=True)
    try:
        yield vulnerable.port, hardened.port
    finally:
        vulnerable.stop()
        hardened.stop()


@asynccontextmanager
async def _express_client(port: int) -> AsyncIterator[GuardedClient]:
    async with httpx.AsyncClient(trust_env=False, timeout=10.0) as http_client:

        async def sender(request: httpx.Request) -> httpx.Response:
            raw_path = request.url.raw_path.decode("ascii", errors="replace")
            target = f"http://127.0.0.1:{port}{raw_path}"
            response = await http_client.request(
                request.method,
                target,
                headers=dict(request.headers),
                content=request.content,
            )
            return httpx.Response(
                status_code=response.status_code,
                headers=response.headers,
                content=response.content,
                request=request,
            )

        yield GuardedClient(_make_guard(), sender)


async def _scan_fastapi(
    *,
    hardened: bool = False,
    seed_url: str | None = None,
    manual_endpoints: tuple[str, ...] = (),
) -> RedAgentResult:
    async with _fastapi_client(hardened=hardened) as client:
        return await RedAgent(
            client,
            domain_id=PYTHON_DOMAIN_ID,
            llm_router=_make_router(),
            seed_url=seed_url,
            manual_endpoints=manual_endpoints,
            max_seconds=None,
        ).run()


async def _scan_express(
    port: int,
    *,
    seed_url: str | None = None,
    manual_endpoints: tuple[str, ...] = (),
) -> RedAgentResult:
    async with _express_client(port) as client:
        return await RedAgent(
            client,
            domain_id=EXPRESS_DOMAIN_ID,
            llm_router=_make_router(),
            seed_url=seed_url,
            manual_endpoints=manual_endpoints,
            max_seconds=None,
        ).run()


def _finding_key(vuln_type: str, endpoint_path: str, parameter: str) -> tuple[str, str, str]:
    return (vuln_type, endpoint_path, parameter.lower())


def _evaluate_stack(
    result: RedAgentResult,
    stack_manifest: dict[str, Any],
) -> dict[str, Any]:
    planted = stack_manifest["planted_vulnerabilities"]
    negative_controls = stack_manifest["negative_controls"]

    planted_keys = {
        _finding_key(item["vuln_type"], item["endpoint_path"], item["parameter"]): item
        for item in planted
    }
    crit_high_keys = {
        key for key, item in planted_keys.items() if item["severity"] in {"critical", "high"}
    }
    negative_paths = {item["endpoint_path"] for item in negative_controls}

    emitted_keys = {
        _finding_key(f.vuln_type.value, f.endpoint_path, f.parameter)
        for f in result.findings
    }
    matched_all = emitted_keys & set(planted_keys)
    matched_crit_high = emitted_keys & crit_high_keys
    unexpected = emitted_keys - set(planted_keys)
    nc_hits = [f for f in result.findings if f.endpoint_path in negative_paths]

    return {
        "planted_total": len(planted_keys),
        "matched_total": len(matched_all),
        "planted_crit_high": len(crit_high_keys),
        "matched_crit_high": len(matched_crit_high),
        "emitted_total": len(result.findings),
        "unexpected_findings": len(unexpected),
        "unexpected_details": sorted(unexpected),
        "negative_control_hits": len(nc_hits),
        "crit_high_recall": len(matched_crit_high) / len(crit_high_keys),
        "overall_recall": len(matched_all) / len(planted_keys),
    }


def test_manifest_covers_required_planted_vulns_and_negative_controls() -> None:
    manifest = _load_manifest()
    stacks = manifest["stacks"]
    assert set(stacks) == {"python-fastapi", "node-express"}

    total_planted = sum(len(s["planted_vulnerabilities"]) for s in stacks.values())
    total_nc = sum(len(s["negative_controls"]) for s in stacks.values())
    assert 15 <= total_planted <= 20
    assert total_nc == 10


@pytest.mark.asyncio
async def test_phase_1_golden_benchmark_exit_gates(
    express_ports: tuple[int, int],
) -> None:
    manifest = _load_manifest()
    vuln_express_port, hardened_express_port = express_ports

    # 1. Vulnerable + negative-control scans (twice per stack for fingerprint stability).
    py_run1 = await _scan_fastapi(hardened=False)
    py_run2 = await _scan_fastapi(hardened=False)
    node_run1 = await _scan_express(vuln_express_port)
    node_run2 = await _scan_express(vuln_express_port)

    for run in (py_run1, py_run2, node_run1, node_run2):
        assert tuple(cp.phase for cp in run.checkpoints) == PHASE_SEQUENCE
        assert run.llm_degraded is False
        assert run.llm_telemetry.calls == 1
        assert run.rejected_decisions == 0
        assert len(run.triage_annotations) == len(run.findings)

    # 2. Evaluate Recall & per-finding FP on vulnerable fixtures.
    py_stats = _evaluate_stack(py_run1, manifest["stacks"]["python-fastapi"])
    node_stats = _evaluate_stack(node_run1, manifest["stacks"]["node-express"])

    assert py_stats["negative_control_hits"] == 0, py_stats
    assert node_stats["negative_control_hits"] == 0, node_stats
    assert py_stats["unexpected_findings"] == 0, py_stats
    assert node_stats["unexpected_findings"] == 0, node_stats

    total_crit_high = py_stats["planted_crit_high"] + node_stats["planted_crit_high"]
    matched_crit_high = py_stats["matched_crit_high"] + node_stats["matched_crit_high"]
    crit_high_recall = matched_crit_high / total_crit_high
    assert py_stats["crit_high_recall"] >= 0.80, py_stats
    assert node_stats["crit_high_recall"] >= 0.80, node_stats
    assert crit_high_recall >= 0.80

    # 3. 100% Fingerprint Stability across repeated runs.
    py_fp_1 = [f.fingerprint for f in py_run1.findings]
    py_fp_2 = [f.fingerprint for f in py_run2.findings]
    node_fp_1 = [f.fingerprint for f in node_run1.findings]
    node_fp_2 = [f.fingerprint for f in node_run2.findings]
    assert py_fp_1 == py_fp_2
    assert node_fp_1 == node_fp_2
    assert [f.to_dict() for f in py_run1.findings] == [
        f.to_dict() for f in py_run2.findings
    ]
    assert [f.to_dict() for f in node_run1.findings] == [
        f.to_dict() for f in node_run2.findings
    ]

    # 4. Negative Control clean scans (full hardened apps + isolated per-endpoint scans).
    # 22 total clean scans ensure even 1 false positive scan (>= 4.5%) is distinguishable,
    # and 0 false positives gives 0.0% (< 5%) on both per-finding and per-scan FP rates.
    negative_scan_results: list[RedAgentResult] = []
    for _ in range(6):
        negative_scan_results.append(await _scan_fastapi(hardened=True))
        negative_scan_results.append(await _scan_express(hardened_express_port))

    py_nc_paths = [
        "/api/safe/products?q=widget",
        "/safe/echo?message=hello",
        "/api/safe/orders/1",
        "/api/safe/invoices?account_id=1",
        "/safe/session",
    ]
    node_nc_paths = [
        "/api/v1/safe/customers?search=acme",
        "/web/safe/greeting?name=guest",
        "/api/v1/safe/accounts/1",
        "/api/v1/safe/receipts?order_id=1",
        "/web/safe/cookie",
    ]
    for path in py_nc_paths:
        negative_scan_results.append(
            await _scan_fastapi(
                hardened=True,
                seed_url=f"https://{DOMAIN}{path}",
                manual_endpoints=(f"GET {path}",),
            )
        )
    for path in node_nc_paths:
        negative_scan_results.append(
            await _scan_express(
                hardened_express_port,
                seed_url=f"https://{DOMAIN}{path}",
                manual_endpoints=(f"GET {path}",),
            )
        )

    fp_scans = sum(1 for res in negative_scan_results if len(res.findings) > 0)
    fp_findings_nc = sum(len(res.findings) for res in negative_scan_results)
    total_nc_scans = len(negative_scan_results)
    assert total_nc_scans == 22
    per_scan_fp_rate = fp_scans / total_nc_scans
    total_emitted = py_stats["emitted_total"] + node_stats["emitted_total"] + fp_findings_nc
    total_unexpected = (
        py_stats["unexpected_findings"] + node_stats["unexpected_findings"] + fp_findings_nc
    )
    per_finding_fp_rate = total_unexpected / max(total_emitted, 1)

    assert per_scan_fp_rate < 0.05, f"FP scans={fp_scans}/{total_nc_scans}"
    assert per_finding_fp_rate < 0.05, f"Unexpected findings={total_unexpected}/{total_emitted}"

    # Verify prioritization puts critical/high ahead of medium findings.
    assert py_run1.prioritized_findings[0].severity in {Severity.CRITICAL, Severity.HIGH}
    assert node_run1.prioritized_findings[0].severity in {Severity.CRITICAL, Severity.HIGH}

    stability_rate = (
        1.0
        if (
            py_fp_1 == py_fp_2
            and node_fp_1 == node_fp_2
            and len(py_fp_1) > 0
            and len(node_fp_1) > 0
        )
        else 0.0
    )
    summary = {
        "python_fastapi": py_stats,
        "node_express": node_stats,
        "aggregate": {
            "planted_total": py_stats["planted_total"] + node_stats["planted_total"],
            "matched_total": py_stats["matched_total"] + node_stats["matched_total"],
            "planted_crit_high": total_crit_high,
            "matched_crit_high": matched_crit_high,
            "crit_high_recall": round(crit_high_recall, 4),
            "overall_recall": round(
                (py_stats["matched_total"] + node_stats["matched_total"])
                / (py_stats["planted_total"] + node_stats["planted_total"]),
                4,
            ),
            "negative_control_scans": total_nc_scans,
            "fp_scans": fp_scans,
            "per_scan_fp_rate": round(per_scan_fp_rate, 4),
            "per_finding_fp_rate": round(per_finding_fp_rate, 4),
            "fingerprint_stability": stability_rate,
        },
    }
    print("\nGOLDEN_BENCHMARK_METRICS=" + json.dumps(summary, sort_keys=True))
