"""
Workflow Execution Router

Handles workflow execution requests with full security,
billing, and n8n proxy integration.
"""

import time
import uuid
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.config import get_settings
from app.database import DatabaseClient, get_database
from app.dependencies import SecureOrg
from app.schemas import (
    APIResponse,
    WorkflowExecutionRequest,
    WorkflowExecutionResponse,
)
from app.utils.logging import get_logger

logger = get_logger(__name__)

router = APIRouter(prefix="/api/v1", tags=["Execution"])


@router.post(
    "/execute",
    response_model=APIResponse[WorkflowExecutionResponse],
    status_code=status.HTTP_200_OK,
    summary="Execute a workflow",
    description="""
    Execute an n8n workflow with the provided parameters.
    
    **Authentication:** Requires X-Tenant-ID and X-API-Key headers.
    
    **Billing:** Deducts credits atomically. Returns 402 if insufficient credits.
    
    **Rate Limiting:** Subject to organization's rate limit (requests per minute).
    """,
    responses={
        200: {"description": "Workflow executed successfully"},
        400: {"description": "Invalid request parameters"},
        401: {"description": "Authentication failed"},
        402: {"description": "Insufficient credits"},
        403: {"description": "Organization suspended"},
        429: {"description": "Rate limit exceeded"},
        504: {"description": "Workflow execution timeout"},
    },
)
async def execute_workflow(
    request: Request,
    payload: WorkflowExecutionRequest,
    org: SecureOrg,
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[WorkflowExecutionResponse]:
    """
    Execute an n8n workflow.

    This endpoint:
    1. Authenticates the request
    2. Validates the organization is active
    3. Checks and enforces rate limits
    4. Atomically deducts credits
    5. Hydrates tenant secrets
    6. Proxies request to n8n
    7. Returns sanitized response

    Args:
        request: FastAPI request
        payload: Workflow execution request
        org: Authenticated organization (after full security check)
        db: Database client

    Returns:
        WorkflowExecutionResponse: Execution result
    """
    settings = get_settings()
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))
    execution_id = str(uuid.uuid4())
    start_time = time.perf_counter()

    # Default cost per execution (can be made dynamic based on workflow)
    execution_cost = 1

    # Step 1: Atomically deduct credits
    success, remaining_credits, message = await db.deduct_credits(
        tenant_id=org.tenant_id,
        cost=execution_cost,
        workflow_id=str(payload.workflow_id),
        request_id=request_id,
    )

    if not success:
        # Log insufficient credits
        await db.log_security_event(
            org_id=org.org_id,
            action_type="INSUFFICIENT_CREDITS",
            severity="WARN",
            message=message,
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
            context={
                "workflow_id": str(payload.workflow_id),
                "cost": execution_cost,
                "balance": org.credits_balance,
            },
        )

        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail=message,
            headers={"X-Credits-Balance": str(org.credits_balance)},
        )

    # Step 2: Hydrate secrets
    try:
        secrets = await db.get_tenant_credentials(org.org_id, decrypt=True)
    except Exception as e:
        logger.error(
            "Failed to hydrate secrets",
            tenant_id=org.tenant_id,
            error=str(e),
        )
        secrets = {}

    # Step 3: Build n8n payload
    n8n_payload = {
        "parameters": payload.parameters,
        "secrets": secrets,
        "metadata": {
            "org_id": org.org_id,
            "tenant_id": org.tenant_id,
            "execution_id": execution_id,
            "request_id": request_id,
            **payload.metadata,
        },
    }

    # Step 4: Proxy to n8n
    n8n_url = f"{settings.n8n_internal_url}/webhook/{payload.workflow_id}"

    try:
        async with httpx.AsyncClient() as client:
            n8n_response = await client.post(
                n8n_url,
                json=n8n_payload,
                headers={
                    "Content-Type": "application/json",
                    "X-Internal-Secret": settings.n8n_internal_secret.get_secret_value(),
                    "X-Execution-ID": execution_id,
                    "X-Tenant-ID": org.tenant_id,
                },
                timeout=httpx.Timeout(
                    connect=5.0,
                    read=float(payload.timeout_seconds),
                    write=5.0,
                    pool=5.0,
                ),
            )

        execution_time_ms = int((time.perf_counter() - start_time) * 1000)

        # Check n8n response
        if n8n_response.status_code >= 400:
            logger.error(
                "n8n execution failed",
                workflow_id=str(payload.workflow_id),
                status_code=n8n_response.status_code,
                tenant_id=org.tenant_id,
            )

            # Log but don't expose internal details
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Workflow execution failed",
            )

        # Parse n8n response
        try:
            result = n8n_response.json()
        except Exception:
            result = {"raw": n8n_response.text}

        # Log successful execution
        await db.log_security_event(
            org_id=org.org_id,
            action_type="EXECUTE_WORKFLOW",
            severity="INFO",
            message="Workflow executed successfully",
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
            context={
                "workflow_id": str(payload.workflow_id),
                "execution_id": execution_id,
                "execution_time_ms": execution_time_ms,
                "credits_deducted": execution_cost,
                "credits_remaining": remaining_credits,
            },
        )

        logger.info(
            "Workflow executed",
            workflow_id=str(payload.workflow_id),
            execution_id=execution_id,
            execution_time_ms=execution_time_ms,
            tenant_id=org.tenant_id,
        )

        return APIResponse(
            success=True,
            data=WorkflowExecutionResponse(
                execution_id=execution_id,
                workflow_id=str(payload.workflow_id),
                status="completed",
                result=sanitize_response(result),
                credits_remaining=remaining_credits,
                execution_time_ms=execution_time_ms,
            ),
            request_id=request_id,
        )

    except httpx.TimeoutException:
        execution_time_ms = int((time.perf_counter() - start_time) * 1000)

        # Log timeout
        await db.log_security_event(
            org_id=org.org_id,
            action_type="EXECUTE_WORKFLOW",
            severity="WARN",
            message="Workflow execution timeout",
            ip_address=getattr(request.state, "client_ip", None),
            user_agent=getattr(request.state, "user_agent", None),
            context={
                "workflow_id": str(payload.workflow_id),
                "execution_id": execution_id,
                "timeout_seconds": payload.timeout_seconds,
            },
        )

        logger.warning(
            "Workflow timeout",
            workflow_id=str(payload.workflow_id),
            execution_id=execution_id,
            timeout=payload.timeout_seconds,
            tenant_id=org.tenant_id,
        )

        raise HTTPException(
            status_code=status.HTTP_504_GATEWAY_TIMEOUT,
            detail="Workflow execution timed out",
            headers={"X-Execution-ID": execution_id},
        )

    except httpx.RequestError as e:
        execution_time_ms = int((time.perf_counter() - start_time) * 1000)

        logger.error(
            "n8n connection error",
            workflow_id=str(payload.workflow_id),
            error=str(e),
            tenant_id=org.tenant_id,
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Workflow service unavailable",
        )


@router.get(
    "/credits",
    response_model=APIResponse[dict[str, Any]],
    summary="Get credit balance",
    description="Get the current credit balance for the organization.",
)
async def get_credits(
    request: Request,
    org: SecureOrg,
) -> APIResponse[dict[str, Any]]:
    """
    Get current credit balance.

    Args:
        request: FastAPI request
        org: Authenticated organization

    Returns:
        Credit balance information
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    return APIResponse(
        success=True,
        data={
            "tenant_id": org.tenant_id,
            "credits_balance": org.credits_balance,
            "rate_limit_rpm": org.rate_limit_rpm,
        },
        request_id=request_id,
    )


@router.get(
    "/usage",
    response_model=APIResponse[list[dict[str, Any]]],
    summary="Get usage history",
    description="Get credit usage history for the organization.",
)
async def get_usage_history(
    request: Request,
    org: SecureOrg,
    limit: int = 100,
    db: DatabaseClient = Depends(get_database),
) -> APIResponse[list[dict[str, Any]]]:
    """
    Get usage history.

    Args:
        request: FastAPI request
        org: Authenticated organization
        limit: Maximum records to return
        db: Database client

    Returns:
        Usage history records
    """
    request_id = getattr(request.state, "request_id", str(uuid.uuid4()))

    # Clamp limit
    limit = min(max(1, limit), 1000)

    history = await db.get_usage_history(org.org_id, limit)

    # Sanitize history (remove internal IDs)
    sanitized = [
        {
            "workflow_id": record["workflow_id"],
            "cost": record["cost"],
            "credits_before": record["credits_before"],
            "credits_after": record["credits_after"],
            "timestamp": record["created_at"],
        }
        for record in history
    ]

    return APIResponse(
        success=True,
        data=sanitized,
        request_id=request_id,
    )


def sanitize_response(data: Any) -> dict[str, Any]:
    """
    Sanitize response data from n8n.

    Removes potentially sensitive internal data.

    Args:
        data: Response data from n8n

    Returns:
        Sanitized response data
    """
    if not isinstance(data, dict):
        return {"result": data}

    # Keys to remove from response
    sensitive_keys = {
        "secrets",
        "credentials",
        "api_key",
        "password",
        "token",
        "private_key",
        "secret_key",
    }

    sanitized = {}
    for key, value in data.items():
        key_lower = key.lower()
        if any(s in key_lower for s in sensitive_keys):
            continue
        if isinstance(value, dict):
            sanitized[key] = sanitize_response(value)
        elif isinstance(value, list):
            sanitized[key] = [
                sanitize_response(item) if isinstance(item, dict) else item for item in value
            ]
        else:
            sanitized[key] = value

    return sanitized
