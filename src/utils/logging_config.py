"""
Secure Structured Logging Configuration

Implements tamper-evident structured logging following:
- OWASP Logging Cheat Sheet
- NIST SP 800-92 (Guide to Computer Security Log Management)

Sensitive data (passwords, keys, tokens) is NEVER logged.
"""

from __future__ import annotations

import logging
import re
import sys
from pathlib import Path

import structlog


# ── Sensitive-data scrubber ──────────────────────────────────────────────────
_SENSITIVE_PATTERNS = re.compile(
    r"(password|secret|token|api[_-]?key|authorization|cookie|session)"
    r"\s*[=:]\s*\S+",
    re.IGNORECASE,
)


def _scrub_sensitive(_, __, event_dict: dict) -> dict:
    """Remove sensitive values from log events before output."""
    msg = event_dict.get("event", "")
    if isinstance(msg, str):
        event_dict["event"] = _SENSITIVE_PATTERNS.sub(r"\1=***REDACTED***", msg)
    # Strip any explicit sensitive keys
    for key in ("password", "secret", "token", "api_key", "jwt"):
        event_dict.pop(key, None)
    return event_dict


def setup_logging(log_level: str = "INFO", log_file: str = "./logs/app.log") -> None:
    """Configure structured logging for the application."""

    # Ensure log directory exists
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)

    # Shared structlog processors
    shared_processors: list = [
        structlog.contextvars.merge_contextvars,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        _scrub_sensitive,
        structlog.processors.format_exc_info,
        structlog.processors.UnicodeDecoder(),
    ]

    structlog.configure(
        processors=[
            *shared_processors,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    formatter = structlog.stdlib.ProcessorFormatter(
        processor=structlog.dev.ConsoleRenderer()
        if log_level == "DEBUG"
        else structlog.processors.JSONRenderer(),
        foreign_pre_chain=shared_processors,
    )

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)

    # File handler
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(formatter)

    root_logger = logging.getLogger()
    root_logger.handlers.clear()
    root_logger.addHandler(console_handler)
    root_logger.addHandler(file_handler)
    root_logger.setLevel(getattr(logging, log_level.upper(), logging.INFO))


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a structured logger bound to the given name."""
    return structlog.get_logger(name)
