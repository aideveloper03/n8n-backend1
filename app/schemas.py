"""
Pydantic Schemas (V2 Style)

Request and response models with validation and sanitization.
All string inputs are sanitized to prevent XSS attacks.
"""

import re
from datetime import datetime
from typing import Any, Generic, TypeVar
from uuid import UUID

import bleach
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

# Generic type for response data
T = TypeVar("T")


# ============================================
# INPUT SANITIZATION UTILITIES
# ============================================

# Allowed HTML tags (empty = strip all)
ALLOWED_TAGS: list[str] = []
ALLOWED_ATTRIBUTES: dict[str, list[str]] = {}

# Dangerous patterns to detect
DANGEROUS_PATTERNS = [
    r"<script[^>]*>",
    r"</script>",
    r"javascript:",
    r"on\w+\s*=",
    r"<iframe[^>]*>",
    r"</iframe>",
    r"<object[^>]*>",
    r"<embed[^>]*>",
    r"<svg[^>]*onload",
    r"data:text/html",
]

DANGEROUS_REGEX = re.compile("|".join(DANGEROUS_PATTERNS), re.IGNORECASE)


def sanitize_string(value: str) -> str:
    """
    Sanitize a string value to prevent XSS attacks.

    Uses bleach to strip all HTML tags and attributes.

    Args:
        value: Input string to sanitize

    Returns:
        str: Sanitized string
    """
    if not isinstance(value, str):
        return value

    # Use bleach to strip all HTML
    cleaned = bleach.clean(
        value,
        tags=ALLOWED_TAGS,
        attributes=ALLOWED_ATTRIBUTES,
        strip=True,
    )

    return cleaned


def sanitize_dict(data: dict[str, Any]) -> dict[str, Any]:
    """
    Recursively sanitize all string values in a dictionary.

    Args:
        data: Dictionary to sanitize

    Returns:
        dict: Sanitized dictionary
    """
    sanitized = {}
    for key, value in data.items():
        if isinstance(value, str):
            sanitized[key] = sanitize_string(value)
        elif isinstance(value, dict):
            sanitized[key] = sanitize_dict(value)
        elif isinstance(value, list):
            sanitized[key] = [
                sanitize_string(v)
                if isinstance(v, str)
                else sanitize_dict(v)
                if isinstance(v, dict)
                else v
                for v in value
            ]
        else:
            sanitized[key] = value
    return sanitized


def contains_dangerous_content(value: str) -> bool:
    """
    Check if a string contains potentially dangerous content.

    Args:
        value: String to check

    Returns:
        bool: True if dangerous content detected
    """
    return bool(DANGEROUS_REGEX.search(value))


# ============================================
# BASE MODELS
# ============================================


class BaseSchema(BaseModel):
    """Base schema with common configuration."""

    model_config = ConfigDict(
        populate_by_name=True,
        str_strip_whitespace=True,
        validate_default=True,
        extra="forbid",
    )


class TimestampMixin(BaseModel):
    """Mixin for models with timestamps."""

    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime | None = None


# ============================================
# REQUEST SCHEMAS
# ============================================


class WorkflowExecutionRequest(BaseSchema):
    """
    Request model for workflow execution.

    All string values in parameters are automatically sanitized
    to prevent XSS and injection attacks.
    """

    workflow_id: UUID = Field(..., description="UUID of the workflow to execute")
    parameters: dict[str, Any] = Field(
        default_factory=dict, description="Parameters to pass to the workflow"
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict, description="Optional metadata for tracking"
    )
    timeout_seconds: int = Field(
        default=30, ge=5, le=300, description="Execution timeout in seconds"
    )

    @model_validator(mode="after")
    def sanitize_parameters(self) -> "WorkflowExecutionRequest":
        """Sanitize all parameters to prevent XSS."""
        self.parameters = sanitize_dict(self.parameters)
        self.metadata = sanitize_dict(self.metadata)
        return self

    @field_validator("parameters")
    @classmethod
    def validate_parameters(cls, v: dict[str, Any]) -> dict[str, Any]:
        """Validate parameters don't contain dangerous content."""

        def check_values(data: dict[str, Any], path: str = "") -> None:
            for key, value in data.items():
                current_path = f"{path}.{key}" if path else key
                if isinstance(value, str) and contains_dangerous_content(value):
                    raise ValueError(
                        f"Potentially dangerous content detected in parameter: {current_path}"
                    )
                elif isinstance(value, dict):
                    check_values(value, current_path)
                elif isinstance(value, list):
                    for i, item in enumerate(value):
                        if isinstance(item, str) and contains_dangerous_content(item):
                            raise ValueError(
                                f"Potentially dangerous content detected in parameter: {current_path}[{i}]"
                            )
                        elif isinstance(item, dict):
                            check_values(item, f"{current_path}[{i}]")

        check_values(v)
        return v


class CredentialCreateRequest(BaseSchema):
    """Request model for creating a tenant credential."""

    key_name: str = Field(
        ...,
        min_length=1,
        max_length=100,
        pattern=r"^[A-Z][A-Z0-9_]*$",
        description="Credential key name (e.g., STRIPE_SECRET_KEY)",
    )
    value: str = Field(
        ..., min_length=1, max_length=10000, description="Credential value (will be encrypted)"
    )
    description: str | None = Field(
        default=None, max_length=500, description="Optional description"
    )
    is_secret: bool = Field(default=True, description="Whether this is a secret value")


class OrganizationCreateRequest(BaseSchema):
    """Request model for creating an organization."""

    name: str = Field(..., min_length=2, max_length=200, description="Organization name")
    email: str | None = Field(default=None, description="Contact email")
    initial_credits: int = Field(
        default=100, ge=0, le=1000000, description="Initial credit balance"
    )
    rate_limit_rpm: int = Field(
        default=60, ge=1, le=10000, description="Rate limit (requests per minute)"
    )

    @field_validator("name")
    @classmethod
    def sanitize_name(cls, v: str) -> str:
        """Sanitize organization name."""
        return sanitize_string(v)


# ============================================
# RESPONSE SCHEMAS
# ============================================


class APIResponse(BaseSchema, Generic[T]):
    """Standard API response wrapper."""

    success: bool = Field(description="Whether the request was successful")
    data: T | None = Field(default=None, description="Response data")
    error: str | None = Field(default=None, description="Error message if failed")
    request_id: str | None = Field(default=None, description="Request tracking ID")


class WorkflowExecutionResponse(BaseSchema):
    """Response model for workflow execution."""

    execution_id: str = Field(description="Unique execution identifier")
    workflow_id: str = Field(description="Workflow that was executed")
    status: str = Field(description="Execution status")
    result: dict[str, Any] | None = Field(default=None, description="Workflow result data")
    credits_remaining: int = Field(description="Remaining credit balance")
    execution_time_ms: int = Field(description="Execution time in milliseconds")


class OrganizationResponse(BaseSchema):
    """Response model for organization data."""

    id: UUID = Field(description="Organization UUID")
    tenant_id: str = Field(description="Public tenant identifier")
    name: str = Field(description="Organization name")
    credits_balance: int = Field(description="Current credit balance")
    rate_limit_rpm: int = Field(description="Rate limit")
    status: str = Field(description="Organization status")
    created_at: datetime = Field(description="Creation timestamp")


class CredentialResponse(BaseSchema):
    """Response model for credential data (without value)."""

    id: UUID = Field(description="Credential UUID")
    key_name: str = Field(description="Credential key name")
    is_secret: bool = Field(description="Whether this is a secret")
    description: str | None = Field(description="Credential description")
    created_at: datetime = Field(description="Creation timestamp")
    expires_at: datetime | None = Field(description="Expiration timestamp")


class HealthResponse(BaseSchema):
    """Response model for health check."""

    status: str = Field(description="Service status")
    version: str = Field(description="Application version")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    services: dict[str, str] = Field(
        default_factory=dict, description="Status of dependent services"
    )


class CreditBalanceResponse(BaseSchema):
    """Response model for credit balance."""

    tenant_id: str = Field(description="Tenant identifier")
    credits_balance: int = Field(description="Current credit balance")
    last_activity: datetime | None = Field(description="Last activity timestamp")


# ============================================
# ERROR SCHEMAS
# ============================================


class ErrorDetail(BaseSchema):
    """Detailed error information."""

    code: str = Field(description="Error code")
    message: str = Field(description="Error message")
    field: str | None = Field(default=None, description="Field that caused the error")


class ValidationErrorResponse(BaseSchema):
    """Response model for validation errors."""

    success: bool = False
    error: str = "Validation Error"
    details: list[ErrorDetail] = Field(
        default_factory=list, description="Detailed error information"
    )
    request_id: str | None = None
