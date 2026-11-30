"""Deterministic pre-PR diff parser, safety guardrail, and syntax validator.

Every Blue Agent candidate patch passes through this gate before any branch,
commit, or Draft PR is created (AGENTS.md §2, §6, §7, plan.md §13.3).
"""

from __future__ import annotations

import ast
import json
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pydantic import BaseModel, ConfigDict, Field

from mirsad_worker.sanitizer import sanitize_text
from mirsad_worker.sanitizer.rules import (
    redact_api_keys,
    redact_assignments,
    redact_auth_schemes,
    redact_jwts,
    redact_private_keys,
)

DEFAULT_MAX_FILES: Final[int] = 5
DEFAULT_MAX_CHANGED_LINES: Final[int] = 200
DEFAULT_MAX_DIFF_BYTES: Final[int] = 65_536
DEFAULT_MAX_FILE_BYTES: Final[int] = 128_000

_HUNK_HEADER_RE = re.compile(
    r"^@@ -(?P<old_start>\d+)(?:,(?P<old_count>\d+))? "
    r"\+(?P<new_start>\d+)(?:,(?P<new_count>\d+))? @@"
)
_DIFF_GIT_RE = re.compile(r"^diff --git a/(?P<old>.+) b/(?P<new>.+)$")
_SENSITIVE_EXTENSION_SUFFIXES: Final[tuple[str, ...]] = (
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".der",
    ".keystore",
    ".jks",
)
_SENSITIVE_EXACT_NAMES: Final[frozenset[str]] = frozenset(
    {
        "id_rsa",
        "id_rsa.pub",
        "id_ed25519",
        "id_ed25519.pub",
        "id_ecdsa",
        "id_dsa",
        ".npmrc",
        ".pypirc",
        "secrets.yml",
        "secrets.yaml",
        "credentials.json",
    }
)
_PROTECTED_CI_INFRA_EXACT: Final[frozenset[str]] = frozenset(
    {
        ".gitlab-ci.yml",
        "uv.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
    }
)
_PROTECTED_PREFIXES: Final[tuple[str, ...]] = (
    ".github/",
    ".circleci/",
    "infra/",
    "supabase/migrations/",
)
_JS_TS_EXTENSIONS: Final[frozenset[str]] = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
)
_NODE_CHECK_EXTENSIONS: Final[frozenset[str]] = frozenset({".js", ".mjs", ".cjs"})
_NO_NEWLINE_MARKER = "\\ No newline at end of file"


class PatchGuardError(Exception):
    """Typed guardrail failure blocking unsafe or invalid patches."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = sanitize_text(message)[:512]


class PatchPathRejectedError(PatchGuardError):
    def __init__(self, message: str) -> None:
        super().__init__("path_rejected", message)


class PatchProtectedFileError(PatchGuardError):
    def __init__(self, message: str) -> None:
        super().__init__("protected_file", message)


class PatchBoundsExceededError(PatchGuardError):
    def __init__(self, message: str) -> None:
        super().__init__("diff_too_large", message)


class PatchApplyError(PatchGuardError):
    def __init__(self, message: str) -> None:
        super().__init__("patch_apply_failed", message)


class PatchSyntaxError(PatchGuardError):
    def __init__(self, message: str) -> None:
        super().__init__("syntax_invalid", message)


class PatchSecretRejectedError(PatchGuardError):
    def __init__(self, message: str) -> None:
        super().__init__("secret_detected_in_patch", message)


class ProposedFileEdit(BaseModel):
    """Single file edit proposed by the Blue Agent."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=256)
    unified_diff: str = Field(min_length=1, max_length=DEFAULT_MAX_DIFF_BYTES)


@dataclass(frozen=True, slots=True)
class PatchLimits:
    max_files: int = DEFAULT_MAX_FILES
    max_changed_lines: int = DEFAULT_MAX_CHANGED_LINES
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES


@dataclass(frozen=True, slots=True)
class AppliedFilePatch:
    path: str
    patched_text: str
    sanitized_diff: str
    added_lines: int
    removed_lines: int


@dataclass(frozen=True, slots=True)
class ValidatedPatch:
    edits: tuple[AppliedFilePatch, ...]
    sanitized_diff_text: str
    files_changed: tuple[str, ...]
    added_lines: int
    removed_lines: int


def validate_patch_path(
    raw_path: str,
    *,
    allowlisted_paths: frozenset[str] = frozenset(),
) -> str:
    """Validate and normalize a repository-relative POSIX path cleanly.

    Blocks traversal (..), absolute paths, backslashes, NUL/control bytes,
    symlink/git metadata, secrets (.env*, *.pem, *.key), and CI/infra paths
    unless explicitly allowlisted (hard secret files can never be allowlisted).
    """

    if not raw_path or raw_path.strip() != raw_path:
        raise PatchPathRejectedError("Patch path must be non-empty without surrounding whitespace.")
    if "\x00" in raw_path or any(ord(ch) < 32 for ch in raw_path):
        raise PatchPathRejectedError("Patch path contains invalid control characters.")
    if "\\" in raw_path:
        raise PatchPathRejectedError("Backslashes are forbidden in repository paths.")
    if raw_path.startswith("/") or raw_path.startswith("~"):
        raise PatchPathRejectedError(f"Absolute or home-relative path rejected: {raw_path}")
    if len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha():
        raise PatchPathRejectedError(f"Drive-prefixed path rejected: {raw_path}")
    if raw_path.endswith("/"):
        raise PatchPathRejectedError(f"Directory path rejected: {raw_path}")

    parts = raw_path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise PatchPathRejectedError(f"Path traversal or relative segment rejected: {raw_path}")

    normalized = posixpath.normpath(raw_path)
    if normalized != raw_path or normalized.startswith("/") or normalized.startswith(".."):
        raise PatchPathRejectedError(f"Non-canonical path rejected: {raw_path}")

    lower = normalized.lower()
    lower_parts = [p.lower() for p in parts]
    basename = lower_parts[-1]

    # Immutable sensitive targets: never allowlisted.
    if lower_parts[0] == ".git":
        raise PatchProtectedFileError(f"Protected VCS metadata path rejected: {normalized}")
    if any(seg == ".env" or seg.startswith(".env.") for seg in lower_parts):
        raise PatchProtectedFileError(f"Protected environment file rejected: {normalized}")
    if lower.endswith(_SENSITIVE_EXTENSION_SUFFIXES) or basename in _SENSITIVE_EXACT_NAMES:
        raise PatchProtectedFileError(f"Protected key/credential file rejected: {normalized}")

    if normalized in allowlisted_paths:
        return normalized

    if any(lower.startswith(prefix) for prefix in _PROTECTED_PREFIXES):
        raise PatchProtectedFileError(f"Protected CI/infra/migration path rejected: {normalized}")
    if (
        lower in _PROTECTED_CI_INFRA_EXACT
        or basename in _PROTECTED_CI_INFRA_EXACT
        or basename == "dockerfile"
        or basename.startswith("dockerfile.")
        or (basename.startswith("docker-compose") and basename.endswith((".yml", ".yaml")))
    ):
        raise PatchProtectedFileError(f"Protected Docker/CI/lockfile path rejected: {normalized}")

    return normalized


def _strip_diff_prefix(header_path: str, prefix: str) -> str:
    clean = header_path.strip()
    if clean == "/dev/null":
        raise PatchPathRejectedError("Creating or deleting /dev/null targets is not permitted.")
    if clean.startswith(prefix):
        clean = clean[len(prefix) :]
    elif clean.startswith("a/") or clean.startswith("b/"):
        clean = clean[2:]
    return clean


def _parse_and_apply_file_diff(
    original_text: str,
    unified_diff: str,
    expected_path: str,
) -> tuple[str, list[str], int, int, str]:
    raw_lines = unified_diff.splitlines()
    if not raw_lines:
        raise PatchApplyError(f"Empty diff for {expected_path}.")

    hunk_lines: list[str] = []
    saw_hunk = False

    for line in raw_lines:
        if line.startswith(("GIT binary patch", "Binary files ", "literal ", "delta ")):
            raise PatchPathRejectedError(f"Binary patches are rejected for {expected_path}.")
        if line.startswith(("old mode ", "new mode ", "new file mode ", "deleted file mode ")):
            if "120000" in line:
                raise PatchPathRejectedError(f"Symlink mode 120000 rejected for {expected_path}.")
            if line.startswith("deleted file mode "):
                raise PatchPathRejectedError(
                    f"Deleting files via patch is rejected: {expected_path}."
                )
            continue
        if line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            raise PatchPathRejectedError(f"Rename/copy operations rejected for {expected_path}.")
        if line.startswith("index "):
            continue
        if line.startswith("diff --git "):
            m = _DIFF_GIT_RE.match(line)
            if not m:
                raise PatchApplyError(f"Malformed diff --git header for {expected_path}.")
            old_p = validate_patch_path(m.group("old"))
            new_p = validate_patch_path(m.group("new"))
            if old_p != expected_path or new_p != expected_path:
                raise PatchPathRejectedError(
                    f"Diff header path mismatch for {expected_path}."
                )
            continue
        if line.startswith("--- "):
            src = validate_patch_path(_strip_diff_prefix(line[4:].split("\t")[0], "a/"))
            if src != expected_path:
                raise PatchPathRejectedError(f"--- path mismatch for {expected_path}.")
            continue
        if line.startswith("+++ "):
            dst = validate_patch_path(_strip_diff_prefix(line[4:].split("\t")[0], "b/"))
            if dst != expected_path:
                raise PatchPathRejectedError(f"+++ path mismatch for {expected_path}.")
            continue
        if line.startswith("@@ "):
            saw_hunk = True
            hunk_lines.append(line)
            continue
        if not saw_hunk:
            # Reject unexpected pre-hunk instructions/headers rather than skipping them silently.
            raise PatchApplyError(f"Unexpected diff header line before hunk in {expected_path}.")
        hunk_lines.append(line)

    if not saw_hunk:
        raise PatchApplyError(f"No unified diff hunks found for {expected_path}.")

    orig_has_trailing_nl = original_text.endswith("\n")
    orig_lines = original_text.splitlines()

    result_lines: list[str] = []
    added_lines_text: list[str] = []
    added_count = 0
    removed_count = 0
    orig_cursor = 0
    idx = 0
    normalized_body_lines: list[str] = []

    while idx < len(hunk_lines):
        header = hunk_lines[idx]
        match = _HUNK_HEADER_RE.match(header)
        if not match:
            raise PatchApplyError(f"Malformed hunk header in {expected_path}: {header}")
        old_start = int(match.group("old_start"))
        old_count = int(match.group("old_count") or "1")
        new_count = int(match.group("new_count") or "1")
        idx += 1

        target_orig_index = max(old_start - 1, 0)
        if target_orig_index < orig_cursor or target_orig_index > len(orig_lines):
            raise PatchApplyError(
                f"Hunk out of bounds in {expected_path} at line {old_start}."
            )

        while orig_cursor < target_orig_index:
            result_lines.append(orig_lines[orig_cursor])
            orig_cursor += 1

        normalized_body_lines.append(header)
        seen_old = 0
        seen_new = 0

        while idx < len(hunk_lines) and not hunk_lines[idx].startswith("@@ "):
            hline = hunk_lines[idx]
            idx += 1
            if hline == _NO_NEWLINE_MARKER:
                normalized_body_lines.append(hline)
                continue
            if not hline:
                # Some serializers trim trailing spaces on empty context lines.
                prefix = " "
                text = ""
            else:
                prefix = hline[0]
                text = hline[1:]

            if prefix == " ":
                if orig_cursor >= len(orig_lines) or orig_lines[orig_cursor] != text:
                    raise PatchApplyError(
                        f"Context line mismatch in {expected_path} at line {orig_cursor + 1}."
                    )
                result_lines.append(text)
                normalized_body_lines.append(f" {text}")
                orig_cursor += 1
                seen_old += 1
                seen_new += 1
            elif prefix == "-":
                if orig_cursor >= len(orig_lines) or orig_lines[orig_cursor] != text:
                    raise PatchApplyError(
                        f"Removed line mismatch in {expected_path} at line {orig_cursor + 1}."
                    )
                normalized_body_lines.append(f"-{text}")
                orig_cursor += 1
                seen_old += 1
                removed_count += 1
            elif prefix == "+":
                result_lines.append(text)
                normalized_body_lines.append(f"+{text}")
                added_lines_text.append(text)
                seen_new += 1
                added_count += 1
            else:
                raise PatchApplyError(f"Invalid hunk line prefix {prefix!r} in {expected_path}.")

        if seen_old != old_count or seen_new != new_count:
            raise PatchApplyError(
                f"Hunk line count mismatch in {expected_path}: "
                f"expected -{old_count}/+{new_count}, got -{seen_old}/+{seen_new}."
            )

    while orig_cursor < len(orig_lines):
        result_lines.append(orig_lines[orig_cursor])
        orig_cursor += 1

    if added_count + removed_count == 0:
        raise PatchApplyError(f"Patch for {expected_path} contains zero changed lines.")

    patched_text = "\n".join(result_lines)
    if result_lines and orig_has_trailing_nl:
        patched_text += "\n"

    canonical_diff = "\n".join(
        [
            f"diff --git a/{expected_path} b/{expected_path}",
            f"--- a/{expected_path}",
            f"+++ b/{expected_path}",
            *normalized_body_lines,
        ]
    )
    return patched_text, added_lines_text, added_count, removed_count, canonical_diff


def _scan_added_lines_for_secrets(added_lines: list[str], path: str) -> None:
    """Reject hardcoded credentials/keys/tokens in newly added source lines."""

    for line in added_lines:
        scrubbed = redact_private_keys(line)
        scrubbed = redact_jwts(scrubbed)
        scrubbed = redact_auth_schemes(scrubbed)
        scrubbed = redact_api_keys(scrubbed)
        scrubbed = redact_assignments(scrubbed)
        if scrubbed != line:
            raise PatchSecretRejectedError(
                f"Generated patch introduces secret-like material in {path}."
            )


def _validate_js_ts_syntax(path: str, content: str) -> None:
    """Lightweight deterministic JS/TS lexical delimiter & literal validator."""

    stack: list[str] = []
    template_expr_depths: list[int] = []
    pairs = {"(": ")", "[": "]", "{": "}"}
    closing = {")": "(", "]": "[", "}": "{"}

    n = len(content)
    i = 0
    in_line_comment = False
    in_block_comment = False
    quote: str | None = None

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
            i += 1
            continue

        if in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue

        if quote is not None:
            if ch == "\\":
                i += 2
                continue
            if quote == "`" and ch == "$" and nxt == "{":
                template_expr_depths.append(len(stack))
                stack.append("{")
                quote = None
                i += 2
                continue
            if ch == "\n" and quote in ("'", '"'):
                raise PatchSyntaxError(f"Unterminated string literal in {path}.")
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch == "/" and nxt == "/":
            in_line_comment = True
            i += 2
            continue
        if ch == "/" and nxt == "*":
            in_block_comment = True
            i += 2
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch in pairs:
            stack.append(ch)
            i += 1
            continue
        if ch in closing:
            if not stack or stack[-1] != closing[ch]:
                raise PatchSyntaxError(f"Unmatched {ch!r} delimiter in {path}.")
            stack.pop()
            if ch == "}" and template_expr_depths and len(stack) == template_expr_depths[-1]:
                template_expr_depths.pop()
                quote = "`"
            i += 1
            continue
        i += 1

    if in_block_comment:
        raise PatchSyntaxError(f"Unterminated block comment in {path}.")
    if quote is not None:
        raise PatchSyntaxError(f"Unterminated literal ({quote}) in {path}.")
    if template_expr_depths:
        raise PatchSyntaxError(f"Unterminated template expression in {path}.")
    if stack:
        raise PatchSyntaxError(f"Unclosed delimiter(s) in {path}: {''.join(stack)}")


def validate_file_syntax(path: str, content: str) -> None:
    """Validate patched source syntax/AST deterministically by file extension."""

    _, ext = os.path.splitext(path.lower())
    if ext in {".py", ".pyi"}:
        try:
            ast.parse(content, filename=path)
        except SyntaxError as exc:
            raise PatchSyntaxError(
                f"Python syntax error in {path} line {exc.lineno}: {exc.msg}"
            ) from exc
        return

    if ext == ".json":
        try:
            json.loads(content)
        except json.JSONDecodeError as exc:
            raise PatchSyntaxError(
                f"JSON syntax error in {path} line {exc.lineno}: {exc.msg}"
            ) from exc
        return

    if ext in _JS_TS_EXTENSIONS:
        _validate_js_ts_syntax(path, content)
        if ext in _NODE_CHECK_EXTENSIONS:
            node_bin = shutil.which("node")
            if node_bin is not None:
                _run_node_syntax_check(node_bin, path, ext, content)


def _run_node_syntax_check(node_bin: str, path: str, ext: str, content: str) -> None:
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        suffix=ext,
        delete=True,
    ) as tmp:
        tmp.write(content)
        tmp.flush()
        proc = subprocess.run(  # noqa: S603
            [node_bin, "--check", tmp.name],
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "syntax error").strip().splitlines()[0]
        raise PatchSyntaxError(f"Node syntax check failed for {path}: {err[:200]}")


def validate_and_apply_patch(
    *,
    edits: list[ProposedFileEdit],
    repo_files: Mapping[str, str],
    limits: PatchLimits | None = None,
    allowlisted_paths: frozenset[str] = frozenset(),
) -> ValidatedPatch:
    """Validate every edit against guardrails, apply hunks, check syntax, and sanitize diffs."""

    resolved_limits = limits or PatchLimits()
    if not edits:
        raise PatchApplyError("Proposal contains zero file edits.")
    if len(edits) > resolved_limits.max_files:
        raise PatchBoundsExceededError(
            f"Patch edits {len(edits)} files, exceeding limit of {resolved_limits.max_files}."
        )

    seen_paths: set[str] = set()
    applied_edits: list[AppliedFilePatch] = []
    canonical_diffs: list[str] = []
    total_added = 0
    total_removed = 0

    for edit in edits:
        safe_path = validate_patch_path(edit.path, allowlisted_paths=allowlisted_paths)
        if safe_path in seen_paths:
            raise PatchApplyError(f"Duplicate file edit target: {safe_path}")
        seen_paths.add(safe_path)

        if safe_path not in repo_files:
            raise PatchPathRejectedError(
                f"Target file was not in fetched repository context: {safe_path}"
            )

        original_text = repo_files[safe_path]
        if len(original_text.encode("utf-8")) > resolved_limits.max_file_bytes:
            raise PatchBoundsExceededError(f"Target file {safe_path} exceeds size limit.")

        patched_text, added_lines, added_cnt, removed_cnt, canonical_diff = (
            _parse_and_apply_file_diff(original_text, edit.unified_diff, safe_path)
        )
        if len(patched_text.encode("utf-8")) > resolved_limits.max_file_bytes:
            raise PatchBoundsExceededError(f"Patched file {safe_path} exceeds size limit.")

        total_added += added_cnt
        total_removed += removed_cnt
        if total_added + total_removed > resolved_limits.max_changed_lines:
            raise PatchBoundsExceededError(
                f"Patch changes {total_added + total_removed} lines, "
                f"exceeding limit of {resolved_limits.max_changed_lines}."
            )

        _scan_added_lines_for_secrets(added_lines, safe_path)
        validate_file_syntax(safe_path, patched_text)

        sanitized_diff = sanitize_text(canonical_diff)
        applied_edits.append(
            AppliedFilePatch(
                path=safe_path,
                patched_text=patched_text,
                sanitized_diff=sanitized_diff,
                added_lines=added_cnt,
                removed_lines=removed_cnt,
            )
        )
        canonical_diffs.append(sanitized_diff)

    combined_sanitized_diff = "\n".join(canonical_diffs)
    if len(combined_sanitized_diff.encode("utf-8")) > resolved_limits.max_diff_bytes:
        raise PatchBoundsExceededError(
            f"Combined diff exceeds {resolved_limits.max_diff_bytes} byte limit."
        )

    return ValidatedPatch(
        edits=tuple(applied_edits),
        sanitized_diff_text=combined_sanitized_diff,
        files_changed=tuple(e.path for e in applied_edits),
        added_lines=total_added,
        removed_lines=total_removed,
    )
