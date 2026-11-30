"""Phase 3 Part 1 RLS, cross-tenant repo isolation, and webhook immutability tests."""

from __future__ import annotations

import uuid

import psycopg
import pytest

from conftest import Tenant, as_anon, as_service, as_user


def test_github_installation_credentials_never_client_readable(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants
    as_user(conn, a.user_id)
    row = conn.execute("select count(*) from public.github_installation_credentials").fetchone()
    assert row is not None and row[0] == 0

    as_anon(conn)
    anon_row = conn.execute(
        "select count(*) from public.github_installation_credentials"
    ).fetchone()
    assert anon_row is not None and anon_row[0] == 0


def test_clients_cannot_write_github_installations_or_repos(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_user(conn, a.user_id)

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.github_installations (
              workspace_id, installation_id, account_login
            )
            values (%s, %s, 'forged-org')
            """,
            (a.workspace_id, int(uuid.uuid4().int % 10**9)),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "update public.github_installations set status = 'disconnected' where id = %s",
            (a.ids["github_installation"],),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.repo_connections (
              workspace_id, installation_id, repo_id, repo_full_name
            )
            values (%s, 999999, 888888, 'forged/repo')
            """,
            (b.workspace_id,),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "update public.repo_connections set status = 'disconnected' where id = %s",
            (a.ids["repo"],),
        )


def test_owner_cannot_tamper_domain_repo_connection_via_postgrest(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_user(conn, a.user_id)

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "update public.domains set repo_connection_id = %s where id = %s",
            (a.ids["repo"], a.ids["domain"]),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "update public.domains set repo_connection_id = %s where id = %s",
            (b.ids["repo"], a.ids["domain"]),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.domains (
              workspace_id, name, environment, repo_connection_id
            )
            values (%s, %s, 'staging', %s)
            """,
            (a.workspace_id, f"forged-repo-{uuid.uuid4().hex[:6]}.example.com", a.ids["repo"]),
        )


def test_db_trigger_blocks_cross_workspace_domain_repo_link(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_service(conn)

    # Same workspace succeeds
    conn.execute(
        "update public.domains set repo_connection_id = %s where id = %s",
        (a.ids["repo"], a.ids["domain"]),
    )

    # Cross-workspace fails even under service_role
    with pytest.raises(psycopg.errors.RaiseException, match="same workspace"):
        conn.execute(
            "update public.domains set repo_connection_id = %s where id = %s",
            (b.ids["repo"], a.ids["domain"]),
        )


def test_installation_id_uniqueness_blocks_cross_tenant_claim(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_service(conn)
    existing_inst_id = conn.execute(
        "select installation_id from public.github_installations where id = %s",
        (a.ids["github_installation"],),
    ).fetchone()
    assert existing_inst_id is not None

    with pytest.raises(psycopg.errors.UniqueViolation):
        conn.execute(
            """
            insert into public.github_installations (
              workspace_id, installation_id, account_login
            )
            values (%s, %s, 'hijack-attempt')
            """,
            (b.workspace_id, existing_inst_id[0]),
        )


def test_webhook_deliveries_unique_delivery_id_and_client_blocked(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants
    delivery_id = f"del-{uuid.uuid4()}"
    as_service(conn)
    conn.execute(
        """
        insert into public.webhook_deliveries (
          delivery_id, event, action, installation_id, payload_sha256, status
        )
        values (%s, 'push', 'pushed', 12345, 'abc123', 'processed')
        """,
        (delivery_id,),
    )
    with pytest.raises(psycopg.errors.UniqueViolation):
        conn.execute(
            "insert into public.webhook_deliveries (delivery_id, event) values (%s, 'push')",
            (delivery_id,),
        )

    as_user(conn, a.user_id)
    deliveries = conn.execute("select count(*) from public.webhook_deliveries").fetchone()
    assert deliveries is not None and deliveries[0] == 0
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "insert into public.webhook_deliveries (delivery_id, event) values (%s, 'push')",
            (f"forged-{uuid.uuid4()}",),
        )
