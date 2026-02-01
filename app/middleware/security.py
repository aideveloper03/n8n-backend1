"""
Security Middleware

Provides authentication, authorization, and security logging
for all API requests.
"""

import time
import uuid
from collections.abc import Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp

from app.config import get_settings
from app.utils.crypto import generate_request_fingerprint
from app.utils.logging import get_logger

logger = get_logger(__name__)


class SecurityMiddleware(BaseHTTPMiddleware):
    """
    Security middleware for request processing.

    Features:
    - Request ID generation
    - Request timing
    - Security headers
    - Request fingerprinting
    - Error sanitization
    """

    def __init__(self, app: ASGIApp) -> None:
        """
        Initialize security middleware.

        Args:
            app: ASGI application
        """
        super().__init__(app)
        self._settings = get_settings()

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Response]
    ) -> Response:
        """
        Process request through security middleware.

        Args:
            request: Incoming request
            call_next: Next middleware/handler

        Returns:
            Response: Processed response
        """
        # Generate request ID
        request_id = str(uuid.uuid4())
        request.state.request_id = request_id

        # Record start time
        start_time = time.perf_counter()

        # Extract client info
        client_ip = self._get_client_ip(request)
        user_agent = request.headers.get("User-Agent", "")

        # Store in request state
        request.state.client_ip = client_ip
        request.state.user_agent = user_agent

        # Generate fingerprint
        request.state.fingerprint = generate_request_fingerprint(client_ip, user_agent)

        # Log request (sanitized)
        logger.info(
            "Request received",
            request_id=request_id,
            method=request.method,
            path=request.url.path,
            client_ip=client_ip,
        )

        try:
            # Process request
            response = await call_next(request)

            # Calculate duration
            duration_ms = int((time.perf_counter() - start_time) * 1000)

            # Add security headers
            response = self._add_security_headers(response, request_id)

            # Log response
            logger.info(
                "Request completed",
                request_id=request_id,
                status_code=response.status_code,
                duration_ms=duration_ms,
            )

            return response

        except Exception as e:
            # Calculate duration
            duration_ms = int((time.perf_counter() - start_time) * 1000)

            # Log error
            logger.error(
                "Request failed",
                request_id=request_id,
                error=str(e),
                duration_ms=duration_ms,
            )

            raise

    def _get_client_ip(self, request: Request) -> str:
        """
        Extract client IP from request.

        Handles X-Forwarded-For header for proxy scenarios.

        Args:
            request: Incoming request

        Returns:
            str: Client IP address
        """
        # Check X-Forwarded-For header (for reverse proxy)
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            # Take the first IP (original client)
            return forwarded_for.split(",")[0].strip()

        # Check X-Real-IP header
        real_ip = request.headers.get("X-Real-IP")
        if real_ip:
            return real_ip.strip()

        # Fall back to direct connection
        if request.client:
            return request.client.host

        return "unknown"

    def _add_security_headers(self, response: Response, request_id: str) -> Response:
        """
        Add security headers to response.

        Args:
            response: Response object
            request_id: Request tracking ID

        Returns:
            Response: Response with security headers
        """
        # Request tracking
        response.headers["X-Request-ID"] = request_id

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"

        # Content Security Policy
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; " "frame-ancestors 'none'"
        )

        # Remove sensitive headers
        if "Server" in response.headers:
            del response.headers["Server"]

        # Cache control for API responses
        if "Cache-Control" not in response.headers:
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"

        return response


class RequestValidationMiddleware(BaseHTTPMiddleware):
    """
    Request validation middleware.

    Validates request size, content type, and other parameters.
    """

    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Response]
    ) -> Response:
        """
        Validate and process request.

        Args:
            request: Incoming request
            call_next: Next middleware/handler

        Returns:
            Response: Processed response
        """
        # Check content length
        content_length = request.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) > self.MAX_CONTENT_LENGTH:
                    return Response(
                        content='{"error": "Request entity too large"}',
                        status_code=413,
                        media_type="application/json",
                    )
            except ValueError:
                pass

        # Validate content type for POST/PUT/PATCH
        if request.method in ("POST", "PUT", "PATCH"):
            content_type = request.headers.get("Content-Type", "")
            if not content_type.startswith(("application/json", "multipart/form-data")):
                # Allow but log unusual content types
                logger.warning(
                    "Unusual content type",
                    method=request.method,
                    content_type=content_type,
                    path=request.url.path,
                )

        return await call_next(request)
