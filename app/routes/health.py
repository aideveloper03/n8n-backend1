"""
Health Check Router

Provides health and readiness endpoints for monitoring
and Kubernetes/Docker health checks.
"""

from datetime import UTC, datetime
from typing import Any

import httpx
import redis.asyncio as redis
from fastapi import APIRouter, status

from app import __version__
from app.config import get_settings
from app.middleware.rate_limiter import _redis_pool
from app.schemas import APIResponse, HealthResponse
from app.utils.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(tags=["Health"])


@router.get(
    "/health",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Health check",
    description="Basic health check endpoint for load balancers.",
)
async def health_check() -> HealthResponse:
    """
    Basic health check.

    Returns:
        HealthResponse: Health status
    """
    return HealthResponse(
        status="healthy",
        version=__version__,
        timestamp=datetime.now(UTC),
        services={},
    )


@router.get(
    "/health/ready",
    response_model=HealthResponse,
    status_code=status.HTTP_200_OK,
    summary="Readiness check",
    description="Detailed readiness check including dependencies.",
    responses={
        200: {"description": "All services ready"},
        503: {"description": "One or more services unavailable"},
    },
)
async def readiness_check() -> HealthResponse:
    """
    Detailed readiness check.

    Checks:
    - Redis connectivity
    - n8n availability
    - Supabase connectivity

    Returns:
        HealthResponse: Readiness status with service details
    """
    settings = get_settings()
    services: dict[str, str] = {}
    all_healthy = True

    # Check Redis
    try:
        if _redis_pool:
            await _redis_pool.ping()
            services["redis"] = "healthy"
        else:
            services["redis"] = "not_initialized"
            all_healthy = False
    except redis.RedisError as e:
        services["redis"] = f"unhealthy: {e!s}"
        all_healthy = False

    # Check n8n (internal network)
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{settings.n8n_internal_url}/healthz",
                timeout=5.0,
            )
            if response.status_code == 200:
                services["n8n"] = "healthy"
            else:
                services["n8n"] = f"unhealthy: status {response.status_code}"
                all_healthy = False
    except httpx.RequestError as e:
        services["n8n"] = f"unreachable: {e!s}"
        all_healthy = False

    # Check Supabase (basic connectivity test)
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                f"{settings.supabase_url}/rest/v1/",
                headers={
                    "apikey": settings.supabase_key.get_secret_value(),
                },
                timeout=5.0,
            )
            if response.status_code in (200, 401):  # 401 is expected without proper auth
                services["supabase"] = "healthy"
            else:
                services["supabase"] = f"unhealthy: status {response.status_code}"
                all_healthy = False
    except httpx.RequestError as e:
        services["supabase"] = f"unreachable: {e!s}"
        all_healthy = False

    overall_status = "healthy" if all_healthy else "degraded"

    return HealthResponse(
        status=overall_status,
        version=__version__,
        timestamp=datetime.now(UTC),
        services=services,
    )


@router.get(
    "/health/live",
    status_code=status.HTTP_200_OK,
    summary="Liveness check",
    description="Simple liveness probe for Kubernetes.",
)
async def liveness_check() -> dict[str, str]:
    """
    Simple liveness check.

    Returns:
        dict: Liveness status
    """
    return {"status": "alive"}


@router.get(
    "/",
    response_model=APIResponse[dict[str, Any]],
    status_code=status.HTTP_200_OK,
    summary="API Information",
    description="Get API information and version.",
)
async def api_info() -> APIResponse[dict[str, Any]]:
    """
    Get API information.

    Returns:
        APIResponse: API information
    """
    settings = get_settings()

    return APIResponse(
        success=True,
        data={
            "name": settings.app_name,
            "version": __version__,
            "environment": settings.app_env,
            "documentation": "/docs",
            "openapi": "/openapi.json",
        },
    )
