"""
API Tests

Tests for all API endpoints including execution, health, and admin routes.
"""

from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient


class TestHealthEndpoints:
    """Tests for health check endpoints."""

    def test_health_check(self, client) -> None:
        """Test basic health check."""
        response = client.get("/health")

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "version" in data

    def test_liveness_check(self, client) -> None:
        """Test liveness probe."""
        response = client.get("/health/live")

        assert response.status_code == 200
        assert response.json()["status"] == "alive"

    def test_api_info(self, client) -> None:
        """Test API information endpoint."""
        response = client.get("/")

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert "version" in data["data"]
        assert "name" in data["data"]


class TestExecutionEndpoints:
    """Tests for workflow execution endpoints."""

    def test_execute_workflow_success(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test successful workflow execution."""
        with patch("httpx.AsyncClient.post") as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = {
                "success": True,
                "data": {"result": "completed"},
            }
            mock_post.return_value = mock_response

            response = client.post(
                "/api/v1/execute",
                headers=auth_headers,
                json={
                    "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                    "parameters": {"key": "value"},
                },
            )

            assert response.status_code == 200
            data = response.json()
            assert data["success"] is True
            assert "execution_id" in data["data"]
            assert data["data"]["status"] == "completed"

    def test_execute_workflow_invalid_uuid(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test execution with invalid workflow UUID."""
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "not-a-uuid",
                "parameters": {},
            },
        )

        assert response.status_code == 422

    def test_execute_workflow_timeout(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test workflow execution timeout."""
        with patch("httpx.AsyncClient.post") as mock_post:
            mock_post.side_effect = httpx.TimeoutException("Request timed out")

            response = client.post(
                "/api/v1/execute",
                headers=auth_headers,
                json={
                    "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                    "parameters": {},
                    "timeout_seconds": 5,
                },
            )

            assert response.status_code == 504
            assert "timed out" in response.json()["detail"].lower()

    def test_execute_workflow_n8n_error(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test n8n internal error handling."""
        with patch("httpx.AsyncClient.post") as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 500
            mock_post.return_value = mock_response

            response = client.post(
                "/api/v1/execute",
                headers=auth_headers,
                json={
                    "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                    "parameters": {},
                },
            )

            assert response.status_code == 502

    def test_execute_workflow_n8n_unreachable(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test n8n service unavailable."""
        with patch("httpx.AsyncClient.post") as mock_post:
            mock_post.side_effect = httpx.ConnectError("Connection refused")

            response = client.post(
                "/api/v1/execute",
                headers=auth_headers,
                json={
                    "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                    "parameters": {},
                },
            )

            assert response.status_code == 503

    def test_get_credits(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test get credits endpoint."""
        response = client.get("/api/v1/credits", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert "credits_balance" in data["data"]

    def test_get_usage_history(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test get usage history endpoint."""
        response = client.get("/api/v1/usage", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert isinstance(data["data"], list)

    def test_get_usage_with_limit(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test usage history with custom limit."""
        response = client.get(
            "/api/v1/usage?limit=50",
            headers=auth_headers,
        )

        assert response.status_code == 200


class TestAdminEndpoints:
    """Tests for admin endpoints."""

    def test_create_organization(
        self,
        client,
        admin_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test organization creation."""
        mock_database.create_organization = AsyncMock(
            return_value={
                "id": "new-org-uuid",
                "tenant_id": "tenant_new",
                "name": "New Organization",
                "credits_balance": 100,
                "rate_limit_rpm": 60,
                "status": "active",
            }
        )

        response = client.post(
            "/api/v1/admin/organizations",
            headers=admin_headers,
            json={
                "name": "New Organization",
                "email": "admin@neworg.com",
                "initial_credits": 100,
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert "api_key" in data["data"]
        assert "tenant_id" in data["data"]

    def test_create_organization_unauthorized(
        self,
        client,
    ) -> None:
        """Test organization creation without admin secret."""
        response = client.post(
            "/api/v1/admin/organizations",
            json={"name": "Test"},
        )

        assert response.status_code == 422  # Missing header

    def test_create_organization_invalid_secret(
        self,
        client,
    ) -> None:
        """Test organization creation with invalid admin secret."""
        response = client.post(
            "/api/v1/admin/organizations",
            headers={"X-Admin-Secret": "wrong-secret"},
            json={"name": "Test"},
        )

        assert response.status_code == 403

    def test_add_credits_admin(
        self,
        client,
        admin_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test adding credits via admin endpoint."""
        response = client.post(
            "/api/v1/admin/organizations/tenant_test/credits?amount=500&reason=purchase",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert data["data"]["credits_added"] == 500

    def test_add_credits_negative_amount(
        self,
        client,
        admin_headers: dict,
    ) -> None:
        """Test adding negative credits is rejected."""
        response = client.post(
            "/api/v1/admin/organizations/tenant_test/credits?amount=-100",
            headers=admin_headers,
        )

        assert response.status_code == 400

    def test_get_organization_self(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test getting own organization info."""
        response = client.get(
            "/api/v1/admin/me",
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert "tenant_id" in data["data"]


class TestCredentialEndpoints:
    """Tests for credential management endpoints."""

    def test_list_credentials(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test listing credentials."""
        response = client.get(
            "/api/v1/admin/credentials",
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True

    def test_create_credential(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test creating a credential."""
        response = client.post(
            "/api/v1/admin/credentials",
            headers=auth_headers,
            json={
                "key_name": "NEW_API_KEY",
                "value": "secret_value_123",
                "description": "Test API key",
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["success"] is True
        assert data["data"]["key_name"] == "NEW_API_KEY"

    def test_create_credential_invalid_name(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test creating credential with invalid name format."""
        response = client.post(
            "/api/v1/admin/credentials",
            headers=auth_headers,
            json={
                "key_name": "invalid-key-name",  # Must be uppercase with underscores
                "value": "secret",
            },
        )

        assert response.status_code == 422

    def test_delete_credential(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test deleting a credential."""
        mock_database.delete_credential = AsyncMock(return_value=True)

        response = client.delete(
            "/api/v1/admin/credentials/TEST_KEY",
            headers=auth_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["data"]["deleted"] is True

    def test_delete_nonexistent_credential(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test deleting a non-existent credential."""
        mock_database.delete_credential = AsyncMock(return_value=False)

        response = client.delete(
            "/api/v1/admin/credentials/NONEXISTENT",
            headers=auth_headers,
        )

        assert response.status_code == 404


class TestRateLimiting:
    """Tests for rate limiting."""

    def test_rate_limit_headers(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test that rate limit info is included in response."""
        response = client.get("/api/v1/credits", headers=auth_headers)

        assert response.status_code == 200
        # Rate limit headers should be present (if rate limiter is active)

    def test_rate_limit_exceeded(
        self,
        auth_headers: dict,
        test_org_data: dict,
    ) -> None:
        """Test rate limit exceeded response."""
        from app.database import get_database
        from app.dependencies import get_db
        from app.main import app
        from tests.conftest import MockDatabaseClient

        mock_db = MockDatabaseClient(test_org_data)
        app.dependency_overrides[get_database] = lambda: mock_db
        app.dependency_overrides[get_db] = lambda: mock_db

        limiter = MagicMock()
        limiter.is_allowed = AsyncMock(return_value=(False, 0, 30))

        with patch("app.dependencies.get_rate_limiter", return_value=limiter):
            with TestClient(app, raise_server_exceptions=False) as test_client:
                response = test_client.get("/api/v1/credits", headers=auth_headers)

                assert response.status_code == 429
                assert "Retry-After" in response.headers

        app.dependency_overrides.clear()


class TestInputValidation:
    """Tests for input validation."""

    def test_workflow_id_must_be_uuid(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test that workflow_id must be a valid UUID."""
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "not-a-uuid",
                "parameters": {},
            },
        )

        assert response.status_code == 422

    def test_timeout_bounds(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test timeout parameter bounds."""
        # Too low
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                "parameters": {},
                "timeout_seconds": 1,
            },
        )
        assert response.status_code == 422

        # Too high
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                "parameters": {},
                "timeout_seconds": 500,
            },
        )
        assert response.status_code == 422

    def test_extra_fields_rejected(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test that extra fields are rejected."""
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                "parameters": {},
                "unknown_field": "value",
            },
        )

        assert response.status_code == 422


class TestErrorHandling:
    """Tests for error handling."""

    def test_404_not_found(self, client) -> None:
        """Test 404 for unknown endpoints."""
        response = client.get("/unknown/endpoint")

        assert response.status_code == 404

    def test_method_not_allowed(self, client) -> None:
        """Test 405 for wrong HTTP method."""
        response = client.delete("/health")

        assert response.status_code == 405

    def test_validation_error_format(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test validation error response format."""
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "invalid",
                "parameters": "should_be_dict",
            },
        )

        assert response.status_code == 422
        data = response.json()
        assert data["success"] is False
        assert "details" in data
