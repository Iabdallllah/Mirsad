"""Phase 3 Part 2 RLS, tenant isolation, and patch/job integrity tests."""

from __future__ import annotations

import uuid

import psycopg
import pytest

from conftest import Tenant, as_anon, as_service, as_user


def test_patch_jobs_invisible_and_immutable_to_clients(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, _ = tenants

    as_user(conn, a.user_id)
    row = conn.execute("select count(*) from public.patch_jobs").fetchone()
    assert row is not None and row[0] == 0

    as_anon(conn)
    anon_row = conn.execute("select count(*) from public.patch_jobs").fetchone()
    assert anon_row is not None and anon_row[0] == 0

    as_user(conn, a.user_id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.patch_jobs (patch_id, finding_id, workspace_id, status)
            values (%s, %s, %s, 'queued')
            """,
            (a.ids["patch"], a.ids["finding"], a.workspace_id),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "update public.patch_jobs set status = 'failed' where id = %s",
            (a.ids["patch_job"],),
        )


def test_patches_read_isolation_and_zero_client_writes(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants

    as_user(conn, a.user_id)
    a_rows = conn.execute("select id from public.patches").fetchall()
    assert [str(r[0]) for r in a_rows] == [a.ids["patch"]]

    b_probe = conn.execute(
        "select count(*) from public.patches where id = %s",
        (b.ids["patch"],),
    ).fetchone()
    assert b_probe is not None and b_probe[0] == 0

    as_anon(conn)
    anon_probe = conn.execute("select count(*) from public.patches").fetchone()
    assert anon_probe is not None and anon_probe[0] == 0

    as_user(conn, a.user_id)
    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            """
            insert into public.patches (workspace_id, finding_id, branch_name, status)
            values (%s, %s, %s, 'draft')
            """,
            (a.workspace_id, a.ids["finding"], f"forged-{uuid.uuid4().hex[:8]}"),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute(
            "update public.patches set status = 'merged' where id = %s",
            (a.ids["patch"],),
        )

    with pytest.raises(psycopg.errors.InsufficientPrivilege):
        conn.execute("delete from public.patches where id = %s", (a.ids["patch"],))


def test_patch_and_job_same_workspace_guards_and_active_uniqueness(
    conn: psycopg.Connection, tenants: tuple[Tenant, Tenant]
) -> None:
    a, b = tenants
    as_service(conn)

    # Cross-workspace finding_id rejected
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute(
            """
            insert into public.patches (
              workspace_id, finding_id, domain_id, repo_connection_id, branch_name
            )
            values (%s, %s, %s, %s, %s)
            """,
            (
                a.workspace_id,
                b.ids["finding"],
                a.ids["domain"],
                a.ids["repo"],
                f"xws-find-{uuid.uuid4().hex[:8]}",
            ),
        )

    # Cross-workspace repo_connection_id rejected
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute(
            """
            insert into public.patches (
              workspace_id, finding_id, domain_id, repo_connection_id, branch_name
            )
            values (%s, %s, %s, %s, %s)
            """,
            (
                a.workspace_id,
                a.ids["finding"],
                a.ids["domain"],
                b.ids["repo"],
                f"xws-repo-{uuid.uuid4().hex[:8]}",
            ),
        )

    # At most one queued/running patch per finding; idempotency key unique per workspace
    first_patch = conn.execute(
        """
        insert into public.patches (
          workspace_id, finding_id, domain_id, repo_connection_id,
          branch_name, status, generation_status, idempotency_key
        )
        values (%s, %s, %s, %s, %s, 'draft', 'queued', %s)
        returning id
        """,
        (
            a.workspace_id,
            a.ids["finding"],
            a.ids["domain"],
            a.ids["repo"],
            f"mirsad/fix-1-{uuid.uuid4().hex[:8]}",
            f"idem-{uuid.uuid4().hex[:8]}",
        ),
    ).fetchone()
    assert first_patch is not None
    first_patch_id = str(first_patch[0])

    # Cross-workspace patch_job rejected
    with pytest.raises(psycopg.errors.RaiseException):
        conn.execute(
            """
            insert into public.patch_jobs (patch_id, finding_id, workspace_id, status)
            values (%s, %s, %s, 'queued')
            """,
            (first_patch_id, a.ids["finding"], b.workspace_id),
        )

    # Second active queued patch for the same finding rejected
    with pytest.raises(psycopg.errors.UniqueViolation):
        conn.execute(
            """
            insert into public.patches (
              workspace_id, finding_id, domain_id, repo_connection_id,
              branch_name, status, generation_status, idempotency_key
            )
            values (%s, %s, %s, %s, %s, 'draft', 'queued', %s)
            """,
            (
                a.workspace_id,
                a.ids["finding"],
                a.ids["domain"],
                a.ids["repo"],
                f"mirsad/fix-2-{uuid.uuid4().hex[:8]}",
                f"idem-{uuid.uuid4().hex[:8]}",
            ),
        )

    # Deleting a domain with linked findings/patches/patch_jobs must cascade cleanly
    conn.execute("delete from public.domains where id = %s", (a.ids["domain"],))
    rem = conn.execute(
        "select count(*) from public.patches where workspace_id = %s",
        (a.workspace_id,),
    ).fetchone()
    assert rem is not None and rem[0] == 0
