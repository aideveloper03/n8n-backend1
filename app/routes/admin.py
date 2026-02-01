"""
Admin Router

Administrative endpoints for organization and credential management.
These endpoints require elevated permissions.
"""

import secrets
import uuid
from typing import Any

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status

from app.config import get_settings
from app.database import DatabaseClient, get_database
from app.dependencies import AuthOrg
from app.schemas import (
    APIResponse,
    CredentialCreateRequest,
    CredentialResponse,
    OrganizationCreateRequest,
    OrganizationResponse,
)
from app.utils.crypto import compute_api_key_hash, generate_api_key
from app.utils.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1/admin", tags=["Admin"])


# ============================================
# INTERNAL ADMIN ENDPOINTS
# These require the admin secret header
# ============================================


async def verify_admin_secret(
    x_admin_secret: str = Header(..., alias="X-Admin-Secret"),
) -> bool:
    """
    Verify admin secret for administrative operations.

    Args:
        x_admin_secret: Admin secret from header

    Returns:
        bool: True if valid

    Raises:
        HTTPException: If invalid
    """
    settings = get_settings()

    # Use the n8n internal secret as admin secret (or could be separate)
    expected_secret = settings.n8n_internal_secret.get_secret_value()

    if not secrets.compare_digest(x_admin_secret, expected_secret):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid admin secret",
        )

    return True


@router.post(
    "/organizations",
    response_model=APIResponse[dict[str, Any]],
    status_code=status.HTTP_201_CREATED,
    summary="Create organization",
    description="Create a new organization (admin only).",
    dependencies=[Depends(verify_admin_secret)],
)
async def create_organization(
    request: Request,
    payload: OrganizationCreateRequest,
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[dict[str, Any]]:
    """
    Create a new organization.

    Args:
        request: FastAPI request
        payload: Organization creation request
        db: Database client

    Returns:
        Created organization with API key
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    # Generate tenant ID and API key
    tenant_id = f"tenant_{secrets.token_hex(12)}"
    api_key = generate_api_key(prefix="sg")

    try:
        org = await db.create_organization(
            tenant_id=tenant_id,
            name=payload.name,
            api_key=api_key,
            email=payload.email,
            initial_credits=payload.initial_credits,
            rate_limit_rpm=payload.rate_limit_rpm,
        )

        logger.info(
            "Organization created",
            tenant_id=tenant_id,
            name=payload.name,
        )

        # Return the API key only once (it won't be stored in plain text)
        return APIResponse(
            success=True,
            data={
                "id": org["id"],
                "tenant_id": tenant_id,
                "name": payload.name,
                "api_key": api_key,  # Only returned on creation!
                "credits_balance": payload.initial_credits,
                "rate_limit_rpm": payload.rate_limit_rpm,
                "status": "active",
                "message": "Save the API key securely - it cannot be retrieved again.",
            },
            request_id=request_id,
        )

    except Exception as e:
        logger.error(
            "Failed to create organization",
            name=payload.name,
            error=str(e),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create organization",
        )


@router.post(
    "/organizations/{tenant_id}/credits",
    response_model=APIResponse[dict[str, Any]],
    summary="Add credits",
    description="Add credits to an organization (admin only).",
    dependencies=[Depends(verify_admin_secret)],
)
async def add_credits(
    request: Request,
    tenant_id: str,
    amount: int,
    reason: str = "manual_addition",
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[dict[str, Any]]:
    """
    Add credits to an organization.

    Args:
        request: FastAPI request
        tenant_id: Tenant identifier
        amount: Credits to add
        reason: Reason for addition
        db: Database client

    Returns:
        Updated credit balance
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    if amount <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Amount must be positive",
        )

    success, new_balance, message = await db.add_credits(
        tenant_id=tenant_id,
        amount=amount,
        reason=reason,
    )

    if not success:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=message,
        )

    logger.info(
        "Credits added",
        tenant_id=tenant_id,
        amount=amount,
        new_balance=new_balance,
    )

    return APIResponse(
        success=True,
        data={
            "tenant_id": tenant_id,
            "credits_added": amount,
            "new_balance": new_balance,
            "reason": reason,
        },
        request_id=request_id,
    )


@router.post(
    "/organizations/{tenant_id}/rotate-key",
    response_model=APIResponse[dict[str, Any]],
    summary="Rotate API key",
    description="Rotate an organization's API key (admin only).",
    dependencies=[Depends(verify_admin_secret)],
)
async def rotate_api_key(
    request: Request,
    tenant_id: str,
    rotated_by: str = "admin",
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[dict[str, Any]]:
    """
    Rotate an organization's API key.

    Args:
        request: FastAPI request
        tenant_id: Tenant identifier
        rotated_by: Who initiated the rotation
        db: Database client

    Returns:
        New API key (only shown once)
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    # Verify organization exists
    org = await db.get_organization_by_tenant_id(tenant_id)
    if not org:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Organization not found",
        )

    # Generate new API key
    new_api_key = generate_api_key(prefix="sg")
    new_key_hash = compute_api_key_hash(new_api_key)

    # Use the rotate_api_key RPC
    try:
        response = db.client.rpc(
            "rotate_api_key",
            {
                "p_tenant_id": tenant_id,
                "p_new_key_hash": new_key_hash,
                "p_rotated_by": rotated_by,
            },
        ).execute()

        if response.data and response.data[0].get("success"):
            logger.info(
                "API key rotated",
                tenant_id=tenant_id,
                rotated_by=rotated_by,
            )

            return APIResponse(
                success=True,
                data={
                    "tenant_id": tenant_id,
                    "new_api_key": new_api_key,  # Only shown once!
                    "message": "Save the new API key securely - it cannot be retrieved again.",
                },
                request_id=request_id,
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Failed to rotate API key",
            )

    except Exception as e:
        logger.error(
            "Failed to rotate API key",
            tenant_id=tenant_id,
            error=str(e),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to rotate API key",
        )


# ============================================
# TENANT SELF-SERVICE ENDPOINTS
# These require tenant authentication
# ============================================


@router.get(
    "/me",
    response_model=APIResponse[OrganizationResponse],
    summary="Get organization info",
    description="Get current organization information.",
)
async def get_organization(
    request: Request,
    org: AuthOrg,
) -> APIResponse[OrganizationResponse]:
    """
    Get organization information.

    Args:
        request: FastAPI request
        org: Authenticated organization

    Returns:
        Organization information
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    org_data = request.state.organization

    return APIResponse(
        success=True,
        data=OrganizationResponse(
            id=org_data["id"],
            tenant_id=org_data["tenant_id"],
            name=org_data["name"],
            credits_balance=org_data["credits_balance"],
            rate_limit_rpm=org_data["rate_limit_rpm"],
            status=org_data["status"],
            created_at=org_data["created_at"],
        ),
        request_id=request_id,
    )


@router.get(
    "/credentials",
    response_model=APIResponse[list[CredentialResponse]],
    summary="List credentials",
    description="List all credentials for the organization (values not shown).",
)
async def list_credentials(
    request: Request,
    org: AuthOrg,
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[list[CredentialResponse]]:
    """
    List organization credentials.

    Args:
        request: FastAPI request
        org: Authenticated organization
        db: Database client

    Returns:
        List of credentials (without values)
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    # Get credentials from database (not decrypted)
    response = (
        db.client.table("tenant_credentials")
        .select("id, key_name, is_secret, description, created_at, expires_at")
        .eq("org_id", org.org_id)
        .execute()
    )

    credentials = [
        CredentialResponse(
            id=cred["id"],
            key_name=cred["key_name"],
            is_secret=cred["is_secret"],
            description=cred.get("description"),
            created_at=cred["created_at"],
            expires_at=cred.get("expires_at"),
        )
        for cred in response.data or []
    ]

    return APIResponse(
        success=True,
        data=credentials,
        request_id=request_id,
    )


@router.post(
    "/credentials",
    response_model=APIResponse[CredentialResponse],
    status_code=status.HTTP_201_CREATED,
    summary="Create credential",
    description="Create a new credential for the organization.",
)
async def create_credential(
    request: Request,
    payload: CredentialCreateRequest,
    org: AuthOrg,
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[CredentialResponse]:
    """
    Create a new credential.

    Args:
        request: FastAPI request
        payload: Credential creation request
        org: Authenticated organization
        db: Database client

    Returns:
        Created credential
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    try:
        cred = await db.create_credential(
            org_id=org.org_id,
            key_name=payload.key_name,
            value=payload.value,
            description=payload.description,
            is_secret=payload.is_secret,
        )

        # Log credential access
        await db.log_security_event(
            org_id=org.org_id,
            action_type="CREDENTIAL_ACCESSED",
            severity="INFO",
            message=f"Credential created: {payload.key_name}",
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
        )

        return APIResponse(
            success=True,
            data=CredentialResponse(
                id=cred["id"],
                key_name=cred["key_name"],
                is_secret=cred["is_secret"],
                description=cred.get("description"),
                created_at=cred["created_at"],
                expires_at=cred.get("expires_at"),
            ),
            request_id=request_id,
        )

    except Exception as e:
        if "unique_org_key" in str(e).lower() or "duplicate" in str(e).lower():
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Credential '{payload.key_name}' already exists",
            )

        logger.error(
            "Failed to create credential",
            org_id=org.org_id,
            key_name=payload.key_name,
            error=str(e),
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to create credential",
        )


@router.delete(
    "/credentials/{key_name}",
    response_model=APIResponse[dict[str, Any]],
    summary="Delete credential",
    description="Delete a credential by key name.",
)
async def delete_credential(
    request: Request,
    key_name: str,
    org: AuthOrg,
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[dict[str, Any]]:
    """
    Delete a credential.

    Args:
        request: FastAPI request
        key_name: Credential key name
        org: Authenticated organization
        db: Database client

    Returns:
        Deletion confirmation
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    deleted = await db.delete_credential(org.org_id, key_name)

    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Credential '{key_name}' not found",
        )

    # Log credential deletion
    await db.log_security_event(
        org_id=org.org_id,
        action_type="CREDENTIAL_ACCESSED",
        severity="INFO",
        message=f"Credential deleted: {key_name}",
        ip_address=getattr(request.state, "client_ip", None),
        user_agent=getattr(request.state, "user_agent", None),
    )

    logger.info(
        "Credential deleted",
        org_id=org.org_id,
        key_name=key_name,
    )

    return APIResponse(
        success=True,
        data={
            "key_name": key_name,
            "deleted": True,
        },
        request_id=request_id,
    )
