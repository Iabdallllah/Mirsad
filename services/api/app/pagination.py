"""Opaque cursor pagination helpers (plan.md §10.5)."""

from __future__ import annotations

import base64
import binascii
import json
import uuid
from datetime import datetime

from app.errors import ApiError


def encode_cursor(created_at: datetime, row_id: str) -> str:
    payload = json.dumps({"ts": created_at.isoformat(), "id": row_id}, separators=(",", ":"))
    return base64.urlsafe_b64encode(payload.encode("utf-8")).decode("ascii").rstrip("=")


def decode_cursor(cursor: str | None) -> tuple[datetime, str] | None:
    if cursor is None:
        return None
    stripped = cursor.strip()
    if not stripped:
        return None
    padded = stripped + ("=" * ((4 - len(stripped) % 4) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("cursor must decode to object")
        ts = datetime.fromisoformat(str(data["ts"]))
        row_id = str(uuid.UUID(str(data["id"])))
    except (binascii.Error, UnicodeDecodeError, ValueError, KeyError, TypeError) as exc:
        raise ApiError(422, "INVALID_CURSOR", "Pagination cursor is invalid.") from exc
    return ts, row_id
