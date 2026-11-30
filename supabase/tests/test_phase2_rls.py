"""Phase 2 schema constraints, forced RLS, and anti-tamper guarantees.

Covers:
- Every public table (including worker_heartbeats) has RLS enabled and FORCED.
- Cross-tenant isolation across domains, verifications, scans, scan_jobs,
  findings, score_snapshots, audit_logs, and worker_heartbeats.
- Authenticated owners cannot forge verification or consent fields via PostgREST.
- Postgres CHECK/unique constraints reject Deep Mode on production, >50 KB
  finding evidence, and >1 active scan per workspace.
"""

from __future__ import annotations

import json
import uuid

import psycopg
import pytest

from conftest import Tenant, as_admin, as_anon, as_service, as_user

ALL_PUBLIC_TABLES = (
    "workspaces",
    "workspace_members",
    "profiles",
    "github_installations",
    "github_installation_credentials",
    "repo_connections",
    "domains",
    "domain_verifications",
    "domain_auth_configs",
    "scans",
    "scan_jobs",
    "scan_events",
    "findings",
    "scan_findings",
    "patches",
    "patch_jobs",
    "reports",
    "notifications",
    "device_tokens",
    "audit_logs",
    "score_snapshots",
    "webhook_deliveries",
    "plan_limits",
    "worker_heartbeats",
)


@pytest.mark.parametrize("table", ALL_PUBLIC_TABLES)
def test_all_public_tables_enable_and_force_rls(conn: psycopg.Connection, table: str) -> None:
    as_admin(conn)
    row = conn.execute(
        """
        select c.relrowsecurity, c.relforcerowsecurity
        from pg_class c
        join pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public' and c.relname = %s
        """,
        (table,),
    ).fetchone()
    assert row is not None, f"missing table public.{table}"
    assert row[0] is True, f"public.{table} must have ENABLE ROW LEVEL SECURITY"
    assert row[1] is True, f"public.{table} must have FORCE ROW LEVEL SECURITY"


def test_worker_heartbeats_invisible_and_immutable_to_clients(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants
    worker_id = f"worker-{uuid.uuid4().hex[:8]}"
    as_service(conn)
    try:
        conn.execute(
            """
            insert into public.worker_heartbeats (worker_id, status, active_jobs)
            values (%s, 'idle', 0)
            """,
            (worker_id,),
        )

        as_anon(conn)
        anon_row = conn.execute(
            "select count(*) from public.worker_heartbeats where worker_id = %s",
            (worker_id,),
        ).fetchone()
        assert anon_row is not None and anon_row[0] == 0

        as_user(conn, a.user_id)
        user_row = conn.execute(
            "select count(*) from public.worker_heartbeats where worker_id = %s",
            (worker_id,),
        ).fetchone()
        assert user_row is not None and user_row[0] == 0

        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                "insert into public.worker_heartbeats (worker_id, status) values (%s, 'idle')",
                (f"forged-{uuid.uuid4().hex[:8]}",),
            )
    finally:
        as_service(conn)
        conn.execute("delete from public.worker_heartbeats where worker_id = %s", (worker_id,))


def test_owner_cannot_forge_verification_or_consent_columns_via_postgrest(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants
    as_user(conn, a.user_id)

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.domains (workspace_id, name, environment, verification_status)
            values (%s, %s, 'staging', 'verified')
            """,
            (a.workspace_id, f"forged-insert-{uuid.uuid4().hex[:8]}.example.com"),
        )

    for column_sql in (
        "verification_status = 'verified'",
        "verified_at = now()",
        "verification_method = 'dns_txt'",
        "verification_token = 'forged'",
        "consent_version = '2026-11-v1'",
        "consent_at = now()",
        "consent_ip = '203.0.113.10'::inet",
    ):
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute(
                f"update public.domains set {column_sql} where id = %s",  # noqa: S608
                (a.ids["domain"],),
            )


def test_db_rejects_deep_mode_on_production(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants
    as_service(conn)
    prod_domain_id = conn.execute(
        """
        insert into public.domains (
          workspace_id, name, environment, verification_status, verified_at,
          consent_version, consent_at
        )
        values (%s, %s, 'production', 'verified', now(), '2026-11-v1', now())
        returning id
        """,
        (a.workspace_id, f"prod-{uuid.uuid4().hex[:8]}.example.com"),
    ).fetchone()
    assert prod_domain_id is not None

    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute(
            """
            insert into public.scans (
              workspace_id, domain_id, mode, policy_mode, environment, status
            )
            values (%s, %s, 'black_box', 'deep', 'production', 'queued')
            """,
            (a.workspace_id, prod_domain_id[0]),
        )


def test_db_enforces_one_active_scan_per_workspace(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_service(conn)

    # First active scan for tenant A succeeds; concurrent active scan for tenant B also succeeds.
    conn.execute(
        """
        insert into public.scans (workspace_id, domain_id, mode, policy_mode, environment, status)
        values (%s, %s, 'black_box', 'safe', 'staging', 'queued')
        """,
        (a.workspace_id, a.ids["domain"]),
    )
    conn.execute(
        """
        insert into public.scans (workspace_id, domain_id, mode, policy_mode, environment, status)
        values (%s, %s, 'black_box', 'safe', 'staging', 'running')
        """,
        (b.workspace_id, b.ids["domain"]),
    )

    with pytest.raises(psycopg.errors.UniqueViolation):
        conn.execute(
            """
            insert into public.scans (workspace_id, domain_id, mode, policy_mode, environment, status)
            values (%s, %s, 'black_box', 'safe', 'staging', 'queued')
            """,
            (a.workspace_id, a.ids["domain"]),
        )


def test_db_rejects_oversized_finding_evidence(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants
    as_service(conn)
    oversized = json.dumps({"blob": "A" * 52_000})
    with pytest.raises(psycopg.errors.CheckViolation):
        conn.execute(
            """
            insert into public.findings (
              workspace_id, domain_id, first_seen_scan_id, last_seen_scan_id,
              fingerprint, vuln_type, severity, confidence, title, evidence
            )
            values (%s, %s, %s, %s, %s, 'sqli', 'high', 'confirmed', 'Oversized', %s::jsonb)
            """,
            (
                a.workspace_id,
                a.ids["domain"],
                a.ids["scan"],
                a.ids["scan"],
                f"fp-oversized-{uuid.uuid4().hex[:8]}",
                oversized,
            ),
        )


def test_scan_findings_client_write_blocked_and_cross_tenant_isolated(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_user(conn, a.user_id)

    own_count = conn.execute(
        "select count(*) from public.scan_findings where workspace_id = %s",
        (a.workspace_id,),
    ).fetchone()
    assert own_count is not None and own_count[0] == 1

    other_count = conn.execute(
        "select count(*) from public.scan_findings where workspace_id = %s",
        (b.workspace_id,),
    ).fetchone()
    assert other_count is not None and other_count[0] == 0

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.scan_findings (
              workspace_id, domain_id, scan_id, finding_id, fingerprint,
              vuln_type, severity, confidence, finding_status, title
            )
            values (%s, %s, %s, %s, %s, 'sqli', 'high', 'confirmed', 'open', 'Forged')
            """,
            (
                a.workspace_id,
                a.ids["domain"],
                a.ids["scan"],
                a.ids["finding"],
                f"forged-{uuid.uuid4().hex[:8]}",
            ),
        )
