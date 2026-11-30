"""Unit tests for deterministic Blue Agent patch guardrails & syntax checks."""

from __future__ import annotations

import pytest

from mirsad_worker.patch_guard import (
    PatchApplyError,
    PatchBoundsExceededError,
    PatchLimits,
    PatchPathRejectedError,
    PatchProtectedFileError,
    PatchSecretRejectedError,
    PatchSyntaxError,
    ProposedFileEdit,
    validate_and_apply_patch,
    validate_patch_path,
)


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        " ../secrets.py",
        "../secrets.py",
        "app/../../etc/passwd",
        "/etc/passwd",
        "~/id_rsa",
        "C:\\Windows\\system32\\cmd.exe",
        "app\\main.py",
        "app/routes/",
        "./app/main.py",
        "app//main.py",
        "app/main.py\x00.txt",
    ],
)
def test_validate_patch_path_blocks_traversal_and_unsafe_paths(bad_path: str) -> None:
    with pytest.raises(PatchPathRejectedError):
        validate_patch_path(bad_path)


@pytest.mark.parametrize(
    "protected_path",
    [
        ".env",
        ".env.production",
        "apps/web/.env.local",
        ".git/config",
        ".github/workflows/ci.yml",
        ".github/workflows/deploy.yaml",
        "infra/docker/api.Dockerfile",
        "Dockerfile",
        "Dockerfile.prod",
        "docker-compose.yml",
        "supabase/migrations/20261202000000_phase3_blue_agent.sql",
        "services/worker/uv.lock",
        "package-lock.json",
        "certs/private.pem",
        "certs/server.key",
        "ssh/id_rsa",
        "secrets.yaml",
        "credentials.json",
    ],
)
def test_validate_patch_path_blocks_sensitive_and_ci_files(protected_path: str) -> None:
    with pytest.raises(PatchProtectedFileError):
        validate_patch_path(protected_path)


def test_validate_patch_path_never_allows_env_or_keys_even_when_allowlisted() -> None:
    for forbidden in (".env", "apps/web/.env.local", ".git/HEAD", "private.pem", "id_rsa"):
        with pytest.raises(PatchProtectedFileError):
            validate_patch_path(forbidden, allowlisted_paths=frozenset({forbidden}))

    assert (
        validate_patch_path(
            ".github/workflows/ci.yml",
            allowlisted_paths=frozenset({".github/workflows/ci.yml"}),
        )
        == ".github/workflows/ci.yml"
    )


def test_validate_and_apply_python_patch_and_syntax_check() -> None:
    original = (
        "def query_user(cursor, username: str) -> list[tuple[str]]:\n"
        '    return cursor.execute(f"SELECT id FROM users WHERE name = \'{username}\'")\n'
    )
    diff = (
        "@@ -1,2 +1,2 @@\n"
        " def query_user(cursor, username: str) -> list[tuple[str]]:\n"
        '-    return cursor.execute(f"SELECT id FROM users WHERE name = \'{username}\'")\n'
        '+    return cursor.execute("SELECT id FROM users WHERE name = %s", (username,))\n'
    )
    validated = validate_and_apply_patch(
        edits=[ProposedFileEdit(path="app/db.py", unified_diff=diff)],
        repo_files={"app/db.py": original},
    )
    assert validated.files_changed == ("app/db.py",)
    assert validated.added_lines == 1
    assert validated.removed_lines == 1
    assert "WHERE name = %s" in validated.edits[0].patched_text

    broken_diff = (
        "@@ -1,2 +1,2 @@\n"
        " def query_user(cursor, username: str) -> list[tuple[str]]:\n"
        '-    return cursor.execute(f"SELECT id FROM users WHERE name = \'{username}\'")\n'
        '+    return cursor.execute("unclosed syntax error\n'
    )
    with pytest.raises(PatchSyntaxError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/db.py", unified_diff=broken_diff)],
            repo_files={"app/db.py": original},
        )


def test_validate_js_ts_syntax_check_catches_unclosed_delimiters() -> None:
    original = "export function greet(name: string) {\n  return `hi ${name}`;\n}\n"
    valid_diff = (
        "@@ -1,3 +1,3 @@\n"
        " export function greet(name: string) {\n"
        "-  return `hi ${name}`;\n"
        "+  return `hello ${String(name)}`;\n"
        " }\n"
    )
    ok = validate_and_apply_patch(
        edits=[ProposedFileEdit(path="src/greet.ts", unified_diff=valid_diff)],
        repo_files={"src/greet.ts": original},
    )
    assert "hello" in ok.edits[0].patched_text

    broken_diff = (
        "@@ -1,3 +1,3 @@\n"
        " export function greet(name: string) {\n"
        "-  return `hi ${name}`;\n"
        "+  return `hello ${String(name`;\n"
        " }\n"
    )
    with pytest.raises(PatchSyntaxError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="src/greet.ts", unified_diff=broken_diff)],
            repo_files={"src/greet.ts": original},
        )


def test_validate_and_apply_rejects_symlinks_binary_header_mismatch_and_bounds() -> None:
    original = "x = 1\ny = 2\n"

    symlink_diff = (
        "diff --git a/app/main.py b/app/main.py\n"
        "new file mode 120000\n"
        "@@ -1,1 +1,1 @@\n"
        "-x = 1\n"
        "+x = 2\n"
    )
    with pytest.raises(PatchPathRejectedError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/main.py", unified_diff=symlink_diff)],
            repo_files={"app/main.py": original},
        )

    binary_diff = "GIT binary patch\nliteral 4\n"
    with pytest.raises(PatchPathRejectedError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/main.py", unified_diff=binary_diff)],
            repo_files={"app/main.py": original},
        )

    header_escape_diff = (
        "--- a/app/main.py\n"
        "+++ b/../../outside.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-x = 1\n"
        "+x = 2\n"
    )
    with pytest.raises(PatchPathRejectedError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/main.py", unified_diff=header_escape_diff)],
            repo_files={"app/main.py": original},
        )

    with pytest.raises(PatchPathRejectedError):
        validate_and_apply_patch(
            edits=[
                ProposedFileEdit(
                    path="not_in_repo.py",
                    unified_diff="@@ -1,1 +1,1 @@\n-x = 1\n+x = 2\n",
                )
            ],
            repo_files={"app/main.py": original},
        )

    # Line count budget enforcement
    tight_diff = "@@ -1,2 +1,2 @@\n-x = 1\n-y = 2\n+x = 10\n+y = 20\n"
    with pytest.raises(PatchBoundsExceededError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/main.py", unified_diff=tight_diff)],
            repo_files={"app/main.py": original},
            limits=PatchLimits(max_changed_lines=2),
        )


def test_validate_and_apply_rejects_secret_in_added_lines_and_noop_diff() -> None:
    original = "API_TOKEN = 'old'\n"
    fake_pat = "ghp_" + "1234567890abcdefghijklmnop"
    secret_diff = (
        "@@ -1,1 +1,1 @@\n"
        "-API_TOKEN = 'old'\n"
        f"+API_TOKEN = '{fake_pat}'\n"
    )
    with pytest.raises(PatchSecretRejectedError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/config.py", unified_diff=secret_diff)],
            repo_files={"app/config.py": original},
        )

    noop_diff = "@@ -1,1 +1,1 @@\n API_TOKEN = 'old'\n"
    with pytest.raises(PatchApplyError):
        validate_and_apply_patch(
            edits=[ProposedFileEdit(path="app/config.py", unified_diff=noop_diff)],
            repo_files={"app/config.py": original},
        )
