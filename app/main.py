"""
Sentinel-Gate: B2B SaaS Orchestration Gateway

Main application entry point.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import __version__
from app.config import get_settings
from app.middleware.rate_limiter import close_redis, init_redis
from app.middleware.security import RequestValidationMiddleware, SecurityMiddleware
from app.routes import admin_router, execution_router, health_router
from app.schemas import APIResponse, ValidationErrorResponse
from app.utils.logging import get_logger, setup_logging

# Initialize settings and logging
settings = get_settings()
setup_logging(
    level=settings.log_level,
    json_output=settings.is_production,
    app_name=settings.app_name,
)

logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    """
    Application lifespan manager.

    Handles startup and shutdown events.
    """
    # Startup
    logger.info(
        "Starting Sentinel-Gate",
        version=__version__,
        environment=settings.app_env,
    )

    # Initialize Redis connection
    try:
        await init_redis()
        logger.info("Redis initialized successfully")
    except Exception as e:
        logger.error("Failed to initialize Redis", error=str(e))
        # Continue without Redis (rate limiting will be disabled)

    yield

    # Shutdown
    logger.info("Shutting down Sentinel-Gate")

    # Close Redis connection
    await close_redis()

    logger.info("Sentinel-Gate shutdown complete")


# Create FastAPI application
app = FastAPI(
    title=settings.app_name,
    description="""
    **Sentinel-Gate** is a hardened, multi-tenant API gateway for orchestrating 
    n8n workflows with enterprise-grade security, billing, and rate limiting.
    
    ## Features
    
    - 🔐 **Multi-tenant Authentication**: API key-based auth with signature verification
    - 💳 **Credit-based Billing**: Atomic credit deduction with audit trail
    - 🚦 **Rate Limiting**: Redis-backed sliding window rate limiting
    - 🔒 **Secret Management**: Encrypted storage for tenant credentials
    - 📊 **Audit Logging**: Comprehensive security and usage logging
    
    ## Quick Start
    
    1. Get your Tenant ID and API Key from your admin
    2. Include `X-Tenant-ID` and `X-API-Key` headers in requests
    3. POST to `/api/v1/execute` with your workflow parameters
    
    ## Authentication
    
    All execution endpoints require:
    - `X-Tenant-ID`: Your organization's tenant identifier
    - `X-API-Key`: Your secret API key
    
    For enhanced security, you can also use:
    - `X-Signature`: HMAC-SHA256 signature of the request
    - `X-Timestamp`: Unix timestamp for replay protection
    """,
    version=__version__,
    docs_url="/docs" if not settings.is_production else None,
    redoc_url="/redoc" if not settings.is_production else None,
    openapi_url="/openapi.json" if not settings.is_production else None,
    lifespan=lifespan,
)

# Add middleware (order matters - first added is outermost)
app.add_middleware(RequestValidationMiddleware)
app.add_middleware(SecurityMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-Tenant-ID",
        "X-API-Key",
        "X-Signature",
        "X-Timestamp",
        "X-Request-ID",
    ],
    expose_headers=[
        "X-Request-ID",
        "X-RateLimit-Limit",
        "X-RateLimit-Remaining",
        "X-RateLimit-Reset",
        "X-Credits-Balance",
    ],
)

# Include routers
app.include_router(health_router)
app.include_router(execution_router)
app.include_router(admin_router)


# ============================================
# EXCEPTION HANDLERS
# ============================================


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
) -> JSONResponse:
    """
    Handle Pydantic validation errors.

    Returns a structured error response.
    """
    from app.schemas import ErrorDetail

    errors = []
    for error in exc.errors():
        field = ".".join(str(loc) for loc in error["loc"])
        errors.append(
            ErrorDetail(
                code=error["type"],
                message=error["msg"],
                field=field,
            )
        )

    response = ValidationErrorResponse(
        success=False,
        error="Validation Error",
        details=errors,
        request_id=getattr(request.state, "request_id", None),
    )

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content=response.model_dump(),
    )


@app.exception_handler(Exception)
async def generic_exception_handler(
    request: Request,
    exc: Exception,
) -> JSONResponse:
    """
    Handle unhandled exceptions.

    Logs the error and returns a generic error response.
    """
    request_id = getattr(request.state, "request_id", None)

    logger.exception(
        "Unhandled exception",
        request_id=request_id,
        path=request.url.path,
        method=request.method,
    )

    # Don't expose internal errors in production
    detail = "Internal server error"
    if settings.is_development:
        detail = str(exc)

    response = APIResponse(
        success=False,
        data=None,
        error=detail,
        request_id=request_id,
    )

    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content=response.model_dump(),
    )


# ============================================
# DEVELOPMENT HELPERS
# ============================================

if settings.is_development:

    @app.get("/debug/config", include_in_schema=False)
    async def debug_config() -> dict:
        """Debug endpoint to check configuration (development only)."""
        return {
            "app_name": settings.app_name,
            "app_env": settings.app_env,
            "debug": settings.debug,
            "log_level": settings.log_level,
            "supabase_url": settings.supabase_url,
            "redis_url": settings.redis_url,
            "n8n_internal_url": settings.n8n_internal_url,
        }


# ============================================
# MAIN ENTRY POINT
# ============================================

if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.is_development,
        workers=1 if settings.is_development else 4,
        log_level=settings.log_level.lower(),
    )
