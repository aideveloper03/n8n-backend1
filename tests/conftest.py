"""
Test Configuration and Fixtures

Provides common fixtures for all tests using FastAPI dependency overrides.
"""

import os
from collections.abc import AsyncGenerator, Generator
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import pytest_asyncio
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient

# Set test environment variables before importing app
os.environ.update(
    {
        "APP_ENV": "development",
        "DEBUG": "true",
        "SUPABASE_URL": "https://test.supabase.co",
        "SUPABASE_KEY": "test-anon-key",
        "SUPABASE_SERVICE_ROLE_KEY": "test-service-role-key",
        "REDIS_URL": "redis://localhost:6379/0",
        "N8N_INTERNAL_URL": "http://n8n:5678",
        "N8N_INTERNAL_SECRET": "test-internal-secret-12345678901234567890",
        "ENCRYPTION_KEY": "test-encryption-key-12345678901234567890",
        "JWT_SECRET_KEY": "test-jwt-secret-key-1234567890123456789012345678901234567890",
    }
)


@pytest.fixture(scope="session")
def test_tenant_id() -> str:
    """Test tenant ID."""
    return "tenant_test_001"


@pytest.fixture(scope="session")
def test_api_key() -> str:
    """Test API key."""
    return "sg_test_api_key_12345678901234567890"


def create_test_org_data(tenant_id: str, api_key: str, status: str = "active") -> dict:
    """Create test organization data."""
    from app.utils.crypto import compute_api_key_hash

    return {
        "id": "550e8400-e29b-41d4-a716-446655440000",
        "tenant_id": tenant_id,
        "name": "Test Organization",
        "api_key_hash": compute_api_key_hash(api_key),
        "api_key_salt": None,
        "credits_balance": 1000,
        "rate_limit_rpm": 60,
        "status": status,
        "created_at": "2024-01-01T00:00:00Z",
        "metadata": {},
    }


@pytest.fixture(scope="session")
def test_org_data(test_tenant_id: str, test_api_key: str) -> dict:
    """Test organization data."""
    return create_test_org_data(test_tenant_id, test_api_key)


class MockDatabaseClient:
    """Mock database client for testing."""

    def __init__(self, org_data: dict) -> None:
        self.org_data = org_data
        self._client = MagicMock()
        self._setup_client_mocks()

    def _setup_client_mocks(self) -> None:
        """Setup supabase client mocks."""
        mock_table = MagicMock()
        mock_select = MagicMock()
        mock_eq = MagicMock()
        mock_eq.eq.return_value.execute.return_value = MagicMock(data=[])
        mock_eq.execute.return_value = MagicMock(data=[])
        mock_select.eq.return_value = mock_eq
        mock_table.select.return_value = mock_select
        self._client.table.return_value = mock_table

    @property
    def client(self) -> MagicMock:
        return self._client

    async def get_organization_by_tenant_id(self, tenant_id: str) -> dict | None:
        if tenant_id == self.org_data["tenant_id"]:
            return self.org_data
        return None

    async def get_organization_by_api_key(self, api_key: str) -> dict | None:
        return self.org_data

    async def verify_organization_credentials(
        self, tenant_id: str, api_key: str
    ) -> tuple[bool, dict | None, str]:
        from app.utils.crypto import compute_api_key_hash

        if tenant_id != self.org_data["tenant_id"]:
            return False, None, "Organization not found"

        expected_hash = self.org_data["api_key_hash"]
        computed_hash = compute_api_key_hash(api_key, self.org_data.get("api_key_salt"))

        if computed_hash != expected_hash:
            return False, None, "Invalid API key"

        if self.org_data["status"] != "active":
            return False, self.org_data, f"Organization is {self.org_data['status']}"

        return True, self.org_data, ""

    async def create_organization(self, **kwargs) -> dict:
        return {
            "id": "new-org-uuid",
            "tenant_id": kwargs.get("tenant_id", "tenant_new"),
            "name": kwargs.get("name", "New Organization"),
            "credits_balance": kwargs.get("initial_credits", 100),
            "rate_limit_rpm": kwargs.get("rate_limit_rpm", 60),
            "status": "active",
        }

    async def deduct_credits(self, tenant_id: str, cost: int, **kwargs) -> tuple[bool, int, str]:
        return True, 999, "Success"

    async def add_credits(self, tenant_id: str, amount: int, **kwargs) -> tuple[bool, int, str]:
        return True, 1100, "Success"

    async def get_credit_balance(self, tenant_id: str) -> int | None:
        return 1000

    async def get_tenant_credentials(self, org_id: str, decrypt: bool = True) -> dict[str, str]:
        return {
            "STRIPE_KEY": "sk_test_123",
            "OPENAI_KEY": "sk-test-456",
        }

    async def create_credential(self, **kwargs) -> dict:
        return {
            "id": "550e8400-e29b-41d4-a716-446655440001",
            "key_name": kwargs.get("key_name", "TEST_KEY"),
            "is_secret": kwargs.get("is_secret", True),
            "description": kwargs.get("description"),
            "created_at": "2024-01-01T00:00:00Z",
            "expires_at": None,
        }

    async def delete_credential(self, org_id: str, key_name: str) -> bool:
        return True

    async def log_security_event(self, **kwargs) -> None:
        pass

    async def get_usage_history(self, org_id: str, limit: int = 100) -> list[dict]:
        return []

    async def update_organization_activity(self, org_id: str) -> None:
        pass


@pytest.fixture
def mock_database(test_org_data: dict) -> Generator[MockDatabaseClient, None, None]:
    """Mock database client using dependency override."""
    mock_db = MockDatabaseClient(test_org_data)
    yield mock_db


@pytest.fixture
def mock_rate_limiter() -> Generator[MagicMock, None, None]:
    """Mock rate limiter."""
    limiter = MagicMock()
    limiter.is_allowed = AsyncMock(return_value=(True, 55, 0))
    yield limiter


@pytest.fixture
def client(
    mock_database: MockDatabaseClient,
    mock_rate_limiter: MagicMock,
    test_org_data: dict,
) -> Generator[TestClient, None, None]:
    """Create test client with mocked dependencies."""
    from app.database import get_database
    from app.dependencies import get_db
    from app.main import app

    # Override dependencies
    app.dependency_overrides[get_database] = lambda: mock_database
    app.dependency_overrides[get_db] = lambda: mock_database

    # Patch rate limiter
    with patch("app.dependencies.get_rate_limiter", return_value=mock_rate_limiter):
        with TestClient(app, raise_server_exceptions=False) as test_client:
            yield test_client

    # Clear overrides
    app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def async_client(
    mock_database: MockDatabaseClient,
    mock_rate_limiter: MagicMock,
) -> AsyncGenerator[AsyncClient, None]:
    """Create async test client with mocked dependencies."""
    from app.database import get_database
    from app.dependencies import get_db
    from app.main import app

    app.dependency_overrides[get_database] = lambda: mock_database
    app.dependency_overrides[get_db] = lambda: mock_database

    with patch("app.dependencies.get_rate_limiter", return_value=mock_rate_limiter):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
            yield ac

    app.dependency_overrides.clear()


@pytest.fixture
def auth_headers(test_tenant_id: str, test_api_key: str) -> dict:
    """Authentication headers for requests."""
    return {
        "X-Tenant-ID": test_tenant_id,
        "X-API-Key": test_api_key,
    }


@pytest.fixture
def admin_headers() -> dict:
    """Admin authentication headers."""
    return {
        "X-Admin-Secret": "test-internal-secret-12345678901234567890",
    }
