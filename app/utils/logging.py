"""
Structured Logging Utilities

Provides production-ready structured logging with JSON output
for easy parsing by log aggregation systems.
"""

import logging
import sys
from datetime import UTC, datetime
from typing import Any

import structlog
from structlog.types import Processor


def setup_logging(
    level: str = "INFO", json_output: bool = True, app_name: str = "sentinel-gate"
) -> None:
    """
    Configure structured logging for the application.

    Args:
        level: Log level (DEBUG, INFO, WARNING, ERROR, CRITICAL)
        json_output: Whether to output logs as JSON
        app_name: Application name for log context
    """
    # Set log level
    log_level = getattr(logging, level.upper(), logging.INFO)

    # Configure processors
    shared_processors: list[Processor] = [
        structlog.stdlib.add_log_level,
        structlog.stdlib.add_logger_name,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.UnicodeDecoder(),
    ]

    if json_output:
        # JSON output for production
        processors: list[Processor] = shared_processors + [
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ]
    else:
        # Console output for development
        processors = shared_processors + [
            structlog.dev.ConsoleRenderer(colors=True),
        ]

    # Configure structlog
    structlog.configure(
        processors=processors,
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )

    # Configure standard library logging
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=log_level,
    )

    # Set third-party loggers to WARNING
    for logger_name in ["httpx", "httpcore", "uvicorn.access"]:
        logging.getLogger(logger_name).setLevel(logging.WARNING)


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """
    Get a structured logger instance.

    Args:
        name: Logger name (defaults to module name)

    Returns:
        BoundLogger: Structured logger instance
    """
    return structlog.get_logger(name)


class RequestLogger:
    """
    Context manager for logging request lifecycle.

    Automatically logs request start and completion with timing.
    """

    def __init__(
        self,
        logger: structlog.stdlib.BoundLogger,
        request_id: str,
        method: str,
        path: str,
        tenant_id: str | None = None,
    ) -> None:
        """
        Initialize request logger.

        Args:
            logger: Structured logger instance
            request_id: Unique request identifier
            method: HTTP method
            path: Request path
            tenant_id: Tenant identifier (optional)
        """
        self.logger = logger.bind(
            request_id=request_id,
            method=method,
            path=path,
            tenant_id=tenant_id,
        )
        self.start_time: datetime | None = None
        self.extra_context: dict[str, Any] = {}

    def __enter__(self) -> "RequestLogger":
        """Log request start."""
        self.start_time = datetime.now(UTC)
        self.logger.info("Request started")
        return self

    def __exit__(self, exc_type: type | None, exc_val: Exception | None, exc_tb: Any) -> None:
        """Log request completion with timing."""
        duration_ms = 0
        if self.start_time:
            duration = datetime.now(UTC) - self.start_time
            duration_ms = int(duration.total_seconds() * 1000)

        if exc_val:
            self.logger.error(
                "Request failed",
                duration_ms=duration_ms,
                error=str(exc_val),
                error_type=exc_type.__name__ if exc_type else None,
                **self.extra_context,
            )
        else:
            self.logger.info(
                "Request completed",
                duration_ms=duration_ms,
                **self.extra_context,
            )

    def add_context(self, **kwargs: Any) -> None:
        """Add additional context to be logged on completion."""
        self.extra_context.update(kwargs)


def sanitize_log_data(data: dict[str, Any]) -> dict[str, Any]:
    """
    Sanitize sensitive data from logs.

    Removes or masks sensitive fields like API keys, passwords, etc.

    Args:
        data: Dictionary to sanitize

    Returns:
        dict: Sanitized dictionary
    """
    sensitive_keys = {
        "password",
        "api_key",
        "secret",
        "token",
        "authorization",
        "x-api-key",
        "x-signature",
        "encryption_key",
        "private_key",
        "credentials",
        "auth",
        "bearer",
    }

    sanitized = {}
    for key, value in data.items():
        key_lower = key.lower()

        if any(sensitive in key_lower for sensitive in sensitive_keys):
            sanitized[key] = "[REDACTED]"
        elif isinstance(value, dict):
            sanitized[key] = sanitize_log_data(value)
        elif isinstance(value, str) and len(value) > 100:
            sanitized[key] = value[:50] + "...[truncated]"
        else:
            sanitized[key] = value

    return sanitized
