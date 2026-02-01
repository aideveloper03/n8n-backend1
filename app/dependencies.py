"""
FastAPI Dependencies

Provides dependency injection for authentication, authorization,
rate limiting, and database access.
"""

from typing import Annotated, Any

from fastapi import Depends, Header, HTTPException, Request, status

from app.config import get_settings
from app.database import DatabaseClient, get_database
from app.middleware.rate_limiter import get_rate_limiter
from app.utils.crypto import verify_hmac_signature
from app.utils.logging import get_logger

logger = get_logger(__name__)


class AuthenticatedOrganization:
    """
    Container for authenticated organization data.

    Provides access to organization details after successful authentication.
    """

    def __init__(
        self,
        org_id: str,
        tenant_id: str,
        name: str,
        credits_balance: int,
        rate_limit_rpm: int,
        status: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """
        Initialize authenticated organization.

        Args:
            org_id: Organization UUID
            tenant_id: Public tenant identifier
            name: Organization name
            credits_balance: Current credit balance
            rate_limit_rpm: Rate limit
            status: Organization status
            metadata: Additional metadata
        """
        self.org_id = org_id
        self.tenant_id = tenant_id
        self.name = name
        self.credits_balance = credits_balance
        self.rate_limit_rpm = rate_limit_rpm
        self.status = status
        self.metadata = metadata or {}


async def get_db() -> DatabaseClient:
    """
    Database dependency.

    Returns:
        DatabaseClient: Database client instance
    """
    return get_database()


async def verify_api_key(
    request: Request,
    x_tenant_id: Annotated[str, Header(alias="X-Tenant-ID")],
    x_api_key: Annotated[str, Header(alias="X-API-Key")],
    db: DatabaseClient = Depends(get_db),
) -> AuthenticatedOrganization:
    """
    Verify API key and return authenticated organization.

    This dependency validates:
    1. Tenant ID exists
    2. API key matches the stored hash
    3. Organization is active

    Args:
        request: Current request
        x_tenant_id: Tenant ID from header
        x_api_key: API key from header
        db: Database client

    Returns:
        AuthenticatedOrganization: Authenticated organization data

    Raises:
        HTTPException: If authentication fails
    """
    # Validate credentials
    is_valid, org, error = await db.verify_organization_credentials(x_tenant_id, x_api_key)

    if not is_valid:
        # Log security event
        await db.log_security_event(
            org_id=org["id"] if org else None,
            action_type="UNAUTHORIZED_ATTEMPT",
            severity="WARN",
            message=f"Authentication failed: {error}",
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
            context={
                "tenant_id": x_tenant_id,
                "error": error,
            },
        )

        logger.warning(
            "Authentication failed",
            tenant_id=x_tenant_id,
            error=error,
            ip=getattr(request.state, "client_ip", None),
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "API-Key"},
        )

    # Store org in request state for later use
    request.state.organization = org

    return AuthenticatedOrganization(
        org_id=org["id"],
        tenant_id=org["tenant_id"],
        name=org["name"],
        credits_balance=org["credits_balance"],
        rate_limit_rpm=org["rate_limit_rpm"],
        status=org["status"],
        metadata=org.get("metadata"),
    )


async def verify_signature(
    request: Request,
    x_signature: Annotated[str, Header(alias="X-Signature")],
    x_timestamp: Annotated[str, Header(alias="X-Timestamp")],
    org: AuthenticatedOrganization = Depends(verify_api_key),
    db: DatabaseClient = Depends(get_db),
) -> AuthenticatedOrganization:
    """
    Verify request signature for enhanced security.

    This dependency validates:
    1. Signature matches the expected HMAC-SHA256
    2. Timestamp is within the allowed window (replay protection)

    Args:
        request: Current request
        x_signature: Signature from header
        x_timestamp: Timestamp from header
        org: Authenticated organization (from verify_api_key)
        db: Database client

    Returns:
        AuthenticatedOrganization: Authenticated organization data

    Raises:
        HTTPException: If signature verification fails
    """
    settings = get_settings()

    # Get the raw request body
    body = await request.body()

    # Get the organization's secret key (from credentials)
    credentials = await db.get_tenant_credentials(org.org_id)
    secret_key = credentials.get("SIGNING_SECRET")

    if not secret_key:
        # If no signing secret configured, use a derived key from API key hash
        # This is less secure but allows gradual migration
        org_data = request.state.organization
        secret_key = org_data.get("api_key_hash", "")[:32]

    # Verify signature
    is_valid, error = verify_hmac_signature(
        signature=x_signature,
        timestamp=x_timestamp,
        method=request.method,
        path=request.url.path,
        body=body,
        secret_key=secret_key,
        max_age_seconds=settings.signature_max_age_seconds,
    )

    if not is_valid:
        # Determine if this is an expired timestamp (replay attack)
        action_type = "EXPIRED_TIMESTAMP" if "expired" in error.lower() else "INVALID_SIGNATURE"

        # Log security event
        await db.log_security_event(
            org_id=org.org_id,
            action_type=action_type,
            severity="WARN",
            message=f"Signature verification failed: {error}",
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
            context={
                "error": error,
                "timestamp_provided": x_timestamp,
            },
        )

        logger.warning(
            "Signature verification failed",
            tenant_id=org.tenant_id,
            error=error,
            ip=getattr(request.state, "client_ip", None),
        )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Signature verification failed: {error}",
        )

    return org


async def rate_limit_check(
    request: Request,
    org: AuthenticatedOrganization = Depends(verify_api_key),
    db: DatabaseClient = Depends(get_db),
) -> AuthenticatedOrganization:
    """
    Check rate limit for the organization.

    Uses Redis-based sliding window rate limiting.

    Args:
        request: Current request
        org: Authenticated organization
        db: Database client

    Returns:
        AuthenticatedOrganization: Authenticated organization data

    Raises:
        HTTPException: If rate limit exceeded
    """
    try:
        limiter = get_rate_limiter()
    except RuntimeError:
        # Redis not available - allow request but log warning
        logger.warning(
            "Rate limiter unavailable",
            tenant_id=org.tenant_id,
        )
        return org

    is_allowed, remaining, retry_after = await limiter.is_allowed(
        tenant_id=org.tenant_id,
        limit=org.rate_limit_rpm,
    )

    # Add rate limit headers to request state (for response)
    request.state.rate_limit = {
        "limit": org.rate_limit_rpm,
        "remaining": remaining,
        "reset": retry_after,
    }

    if not is_allowed:
        # Log rate limit hit
        await db.log_security_event(
            org_id=org.org_id,
            action_type="RATE_LIMIT_HIT",
            severity="WARN",
            message="Rate limit exceeded",
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
            context={
                "limit": org.rate_limit_rpm,
                "retry_after": retry_after,
            },
        )

        logger.warning(
            "Rate limit exceeded",
            tenant_id=org.tenant_id,
            limit=org.rate_limit_rpm,
            retry_after=retry_after,
        )

        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded",
            headers={
                "Retry-After": str(retry_after),
                "X-RateLimit-Limit": str(org.rate_limit_rpm),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(retry_after),
            },
        )

    return org


async def verify_active_status(
    org: AuthenticatedOrganization = Depends(verify_api_key),
) -> AuthenticatedOrganization:
    """
    Verify organization is active.

    Args:
        org: Authenticated organization

    Returns:
        AuthenticatedOrganization: Active organization

    Raises:
        HTTPException: If organization is not active
    """
    if org.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Organization is {org.status}",
        )

    return org


async def verify_credits(
    request: Request,
    org: AuthenticatedOrganization = Depends(verify_active_status),
) -> AuthenticatedOrganization:
    """
    Verify organization has credits available.

    Note: This is a soft check. Actual deduction happens atomically later.

    Args:
        request: Current request
        org: Authenticated organization

    Returns:
        AuthenticatedOrganization: Organization with credits

    Raises:
        HTTPException: If no credits available
    """
    if org.credits_balance <= 0:
        logger.warning(
            "No credits available",
            tenant_id=org.tenant_id,
            balance=org.credits_balance,
        )

        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Insufficient credits",
            headers={"X-Credits-Balance": "0"},
        )

    return org


# Type aliases for cleaner dependency injection
AuthOrg = Annotated[AuthenticatedOrganization, Depends(verify_api_key)]
SignedAuthOrg = Annotated[AuthenticatedOrganization, Depends(verify_signature)]
RateLimitedOrg = Annotated[AuthenticatedOrganization, Depends(rate_limit_check)]
ActiveOrg = Annotated[AuthenticatedOrganization, Depends(verify_active_status)]
CreditOrg = Annotated[AuthenticatedOrganization, Depends(verify_credits)]


# Composite dependency for full security
async def full_security_check(
    request: Request,
    org: AuthenticatedOrganization = Depends(rate_limit_check),
    db: DatabaseClient = Depends(get_db),
) -> AuthenticatedOrganization:
    """
    Full security check combining all validations.

    Validates:
    1. API key authentication
    2. Organization is active
    3. Rate limit not exceeded
    4. Has credits available

    Args:
        request: Current request
        org: Rate-limited organization
        db: Database client

    Returns:
        AuthenticatedOrganization: Fully validated organization
    """
    # Verify active status
    if org.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Organization is {org.status}",
        )

    # Verify credits (soft check)
    if org.credits_balance <= 0:
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Insufficient credits",
        )

    return org


SecureOrg = Annotated[AuthenticatedOrganization, Depends(full_security_check)]
