"""
Database Client Module

Provides async Supabase client for database operations.
All operations use the service role key for backend access.
"""

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

from supabase import Client, create_client

from app.config import get_settings
from app.utils.crypto import compute_api_key_hash, decrypt_value, encrypt_value
from app.utils.logging import get_logger

logger = get_logger(__name__)


class DatabaseClient:
    """
    Supabase database client for Sentinel-Gate operations.

    Provides methods for organization, credential, and audit operations.
    """

    def __init__(self) -> None:
        """Initialize the database client."""
        settings = get_settings()
        self._client: Client = create_client(
            settings.supabase_url, settings.supabase_service_role_key.get_secret_value()
        )
        self._encryption_key = settings.encryption_key.get_secret_value()

    @property
    def client(self) -> Client:
        """Get the Supabase client instance."""
        return self._client

    # ============================================
    # ORGANIZATION OPERATIONS
    # ============================================

    async def get_organization_by_tenant_id(self, tenant_id: str) -> dict[str, Any] | None:
        """
        Get organization by tenant ID.

        Args:
            tenant_id: Public tenant identifier

        Returns:
            Organization data or None if not found
        """
        try:
            response = (
                self._client.table("organizations")
                .select("*")
                .eq("tenant_id", tenant_id)
                .is_("deleted_at", "null")
                .execute()
            )

            if response.data and len(response.data) > 0:
                return response.data[0]
            return None
        except Exception as e:
            logger.error("Failed to get organization", tenant_id=tenant_id, error=str(e))
            raise

    async def get_organization_by_api_key(self, api_key: str) -> dict[str, Any] | None:
        """
        Get organization by API key.

        Args:
            api_key: Plain text API key

        Returns:
            Organization data or None if not found
        """
        try:
            # Compute hash of the provided API key
            api_key_hash = compute_api_key_hash(api_key)

            response = (
                self._client.table("organizations")
                .select("*")
                .eq("api_key_hash", api_key_hash)
                .is_("deleted_at", "null")
                .execute()
            )

            if response.data and len(response.data) > 0:
                return response.data[0]
            return None
        except Exception as e:
            logger.error("Failed to get organization by API key", error=str(e))
            raise

    async def verify_organization_credentials(
        self, tenant_id: str, api_key: str
    ) -> tuple[bool, dict[str, Any] | None, str]:
        """
        Verify organization credentials.

        Args:
            tenant_id: Public tenant identifier
            api_key: Plain text API key

        Returns:
            Tuple of (is_valid, org_data, error_message)
        """
        try:
            org = await self.get_organization_by_tenant_id(tenant_id)

            if not org:
                return False, None, "Organization not found"

            # Compute hash and compare
            api_key_hash = compute_api_key_hash(api_key, org.get("api_key_salt"))

            if org["api_key_hash"] != api_key_hash:
                return False, None, "Invalid API key"

            if org["status"] != "active":
                return False, org, f"Organization is {org['status']}"

            return True, org, ""
        except Exception as e:
            logger.error("Failed to verify credentials", tenant_id=tenant_id, error=str(e))
            return False, None, str(e)

    async def create_organization(
        self,
        tenant_id: str,
        name: str,
        api_key: str,
        email: str | None = None,
        initial_credits: int = 100,
        rate_limit_rpm: int = 60,
    ) -> dict[str, Any]:
        """
        Create a new organization.

        Args:
            tenant_id: Public tenant identifier
            name: Organization name
            api_key: Plain text API key (will be hashed)
            email: Contact email
            initial_credits: Initial credit balance
            rate_limit_rpm: Rate limit

        Returns:
            Created organization data
        """
        try:
            api_key_hash = compute_api_key_hash(api_key)

            data = {
                "tenant_id": tenant_id,
                "name": name,
                "email": email,
                "api_key_hash": api_key_hash,
                "credits_balance": initial_credits,
                "rate_limit_rpm": rate_limit_rpm,
                "status": "active",
            }

            response = self._client.table("organizations").insert(data).execute()

            logger.info("Organization created", tenant_id=tenant_id, name=name)

            return response.data[0]
        except Exception as e:
            logger.error("Failed to create organization", tenant_id=tenant_id, error=str(e))
            raise

    async def update_organization_activity(self, org_id: str) -> None:
        """
        Update organization's last activity timestamp.

        Args:
            org_id: Organization UUID
        """
        try:
            self._client.table("organizations").update(
                {"last_activity_at": datetime.utcnow().isoformat()}
            ).eq("id", org_id).execute()
        except Exception as e:
            logger.warning("Failed to update activity", org_id=org_id, error=str(e))

    # ============================================
    # BILLING OPERATIONS
    # ============================================

    async def deduct_credits(
        self,
        tenant_id: str,
        cost: int,
        workflow_id: str | None = None,
        request_id: str | None = None,
    ) -> tuple[bool, int, str]:
        """
        Atomically deduct credits from an organization.

        Uses the database RPC function for atomic operation.

        Args:
            tenant_id: Public tenant identifier
            cost: Number of credits to deduct
            workflow_id: Workflow being executed
            request_id: Request tracking ID

        Returns:
            Tuple of (success, remaining_credits, message)
        """
        try:
            response = self._client.rpc(
                "deduct_credits",
                {
                    "p_tenant_id": tenant_id,
                    "p_cost": cost,
                    "p_workflow_id": workflow_id,
                    "p_request_id": request_id,
                },
            ).execute()

            if response.data and len(response.data) > 0:
                result = response.data[0]
                return (
                    result.get("success", False),
                    result.get("remaining_credits", 0),
                    result.get("message", ""),
                )

            return False, 0, "No response from database"
        except Exception as e:
            logger.error("Failed to deduct credits", tenant_id=tenant_id, cost=cost, error=str(e))
            return False, 0, str(e)

    async def add_credits(
        self, tenant_id: str, amount: int, reason: str = "manual_addition"
    ) -> tuple[bool, int, str]:
        """
        Add credits to an organization.

        Args:
            tenant_id: Public tenant identifier
            amount: Number of credits to add
            reason: Reason for addition

        Returns:
            Tuple of (success, new_balance, message)
        """
        try:
            response = self._client.rpc(
                "add_credits",
                {
                    "p_tenant_id": tenant_id,
                    "p_amount": amount,
                    "p_reason": reason,
                },
            ).execute()

            if response.data and len(response.data) > 0:
                result = response.data[0]
                return (
                    result.get("success", False),
                    result.get("new_balance", 0),
                    result.get("message", ""),
                )

            return False, 0, "No response from database"
        except Exception as e:
            logger.error("Failed to add credits", tenant_id=tenant_id, amount=amount, error=str(e))
            return False, 0, str(e)

    async def get_credit_balance(self, tenant_id: str) -> int | None:
        """
        Get current credit balance for an organization.

        Args:
            tenant_id: Public tenant identifier

        Returns:
            Credit balance or None if not found
        """
        org = await self.get_organization_by_tenant_id(tenant_id)
        if org:
            return org.get("credits_balance", 0)
        return None

    # ============================================
    # CREDENTIAL OPERATIONS
    # ============================================

    async def get_tenant_credentials(self, org_id: str, decrypt: bool = True) -> dict[str, str]:
        """
        Get all credentials for a tenant.

        Args:
            org_id: Organization UUID
            decrypt: Whether to decrypt values

        Returns:
            Dictionary of key_name -> value
        """
        try:
            response = (
                self._client.table("tenant_credentials")
                .select("key_name, encrypted_value, is_secret")
                .eq("org_id", org_id)
                .execute()
            )

            credentials: dict[str, str] = {}
            for cred in response.data or []:
                if decrypt:
                    try:
                        credentials[cred["key_name"]] = decrypt_value(
                            cred["encrypted_value"], self._encryption_key
                        )
                    except Exception as e:
                        logger.error(
                            "Failed to decrypt credential",
                            org_id=org_id,
                            key_name=cred["key_name"],
                            error=str(e),
                        )
                else:
                    credentials[cred["key_name"]] = "[ENCRYPTED]"

            return credentials
        except Exception as e:
            logger.error("Failed to get credentials", org_id=org_id, error=str(e))
            raise

    async def create_credential(
        self,
        org_id: str,
        key_name: str,
        value: str,
        description: str | None = None,
        is_secret: bool = True,
    ) -> dict[str, Any]:
        """
        Create a new credential for a tenant.

        Args:
            org_id: Organization UUID
            key_name: Credential key name
            value: Plain text value (will be encrypted)
            description: Optional description
            is_secret: Whether this is a secret

        Returns:
            Created credential data
        """
        try:
            encrypted_value = encrypt_value(value, self._encryption_key)

            data = {
                "org_id": org_id,
                "key_name": key_name,
                "encrypted_value": encrypted_value,
                "description": description,
                "is_secret": is_secret,
            }

            response = self._client.table("tenant_credentials").insert(data).execute()

            logger.info("Credential created", org_id=org_id, key_name=key_name)

            return response.data[0]
        except Exception as e:
            logger.error(
                "Failed to create credential", org_id=org_id, key_name=key_name, error=str(e)
            )
            raise

    async def delete_credential(self, org_id: str, key_name: str) -> bool:
        """
        Delete a credential.

        Args:
            org_id: Organization UUID
            key_name: Credential key name

        Returns:
            True if deleted, False otherwise
        """
        try:
            response = (
                self._client.table("tenant_credentials")
                .delete()
                .eq("org_id", org_id)
                .eq("key_name", key_name)
                .execute()
            )

            return len(response.data or []) > 0
        except Exception as e:
            logger.error(
                "Failed to delete credential", org_id=org_id, key_name=key_name, error=str(e)
            )
            raise

    # ============================================
    # SECURITY LOGGING
    # ============================================

    async def log_security_event(
        self,
        org_id: str | None,
        action_type: str,
        severity: str,
        message: str,
        ip_address: str | None = None,
        user_agent: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        """
        Log a security event.

        Args:
            org_id: Organization UUID (optional)
            action_type: Type of action
            severity: Log severity
            message: Log message
            ip_address: Client IP
            user_agent: Client User-Agent
            context: Additional context
        """
        try:
            data = {
                "org_id": org_id,
                "action_type": action_type,
                "severity": severity,
                "message": message,
                "ip_address": ip_address,
                "user_agent": user_agent,
                "context": context or {},
            }

            self._client.table("security_logs").insert(data).execute()
        except Exception as e:
            # Don't fail the request if logging fails
            logger.warning("Failed to log security event", action_type=action_type, error=str(e))

    # ============================================
    # USAGE AUDIT
    # ============================================

    async def get_usage_history(self, org_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """
        Get usage history for an organization.

        Args:
            org_id: Organization UUID
            limit: Maximum records to return

        Returns:
            List of usage records
        """
        try:
            response = (
                self._client.table("usage_audit")
                .select("*")
                .eq("org_id", org_id)
                .order("created_at", desc=True)
                .limit(limit)
                .execute()
            )

            return response.data or []
        except Exception as e:
            logger.error("Failed to get usage history", org_id=org_id, error=str(e))
            raise


# Global database client instance
_db_client: DatabaseClient | None = None


def get_database() -> DatabaseClient:
    """
    Get the database client instance.

    Returns:
        DatabaseClient: Database client instance
    """
    global _db_client
    if _db_client is None:
        _db_client = DatabaseClient()
    return _db_client


@asynccontextmanager
async def get_db_session() -> AsyncGenerator[DatabaseClient, None]:
    """
    Context manager for database sessions.

    Yields:
        DatabaseClient: Database client instance
    """
    yield get_database()
