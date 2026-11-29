"""Structured sanitizing JSON logger for the worker (AGENTS.md §4, §7)."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

from .sanitizer import sanitize_data, sanitize_text

_RESERVED_RECORD_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }
)


class JsonSanitizingFormatter(logging.Formatter):
    """Emit structured JSON log lines with all messages and extras sanitized."""

    def format(self, record: logging.LogRecord) -> str:
        raw_message = record.getMessage()
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": sanitize_text(raw_message),
        }
        extras: dict[str, Any] = {}
        for key, value in record.__dict__.items():
            if key in _RESERVED_RECORD_ATTRS or key.startswith("_"):
                continue
            extras[key] = value
        if extras:
            sanitized_extras = sanitize_data(extras)
            if isinstance(sanitized_extras, dict):
                payload.update(sanitized_extras)
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception_type"] = record.exc_info[0].__name__
            if record.exc_info[1] is not None:
                payload["exception_message"] = sanitize_text(str(record.exc_info[1]))
        return json.dumps(payload, ensure_ascii=True, sort_keys=True, default=str)


def configure_worker_logging(*, level: int = logging.INFO) -> logging.Logger:
    """Attach the structured sanitizing JSON formatter to ``mirsad.worker``."""

    logger = logging.getLogger("mirsad.worker")
    logger.setLevel(level)
    if not logger.handlers:
        handler: logging.Handler = logging.StreamHandler()
        handler.setFormatter(JsonSanitizingFormatter())
        logger.addHandler(handler)
    else:
        for existing in logger.handlers:
            existing.setFormatter(JsonSanitizingFormatter())
    logger.propagate = False
    return logger
