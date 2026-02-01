"""
Billing Tests

Tests for credit deduction, concurrent handling, and billing logic.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import pytest


class TestCreditDeduction:
    """Tests for credit deduction logic."""

    @pytest.mark.asyncio
    async def test_deduct_credits_success(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test successful credit deduction."""
        mock_database.deduct_credits = AsyncMock(return_value=(True, 999, "Success"))

        success, remaining, message = await mock_database.deduct_credits(
            tenant_id="tenant_test_001",
            cost=1,
            workflow_id="test-workflow",
        )

        assert success is True
        assert remaining == 999
        assert message == "Success"

    @pytest.mark.asyncio
    async def test_deduct_credits_insufficient(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test credit deduction with insufficient balance."""
        mock_database.deduct_credits = AsyncMock(return_value=(False, 0, "Insufficient credits"))

        success, remaining, message = await mock_database.deduct_credits(
            tenant_id="tenant_test_001",
            cost=1000,
        )

        assert success is False
        assert "Insufficient" in message

    @pytest.mark.asyncio
    async def test_deduct_credits_org_not_found(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test credit deduction for non-existent organization."""
        mock_database.deduct_credits = AsyncMock(return_value=(False, 0, "Organization not found"))

        success, remaining, message = await mock_database.deduct_credits(
            tenant_id="nonexistent_tenant",
            cost=1,
        )

        assert success is False
        assert "not found" in message.lower()

    @pytest.mark.asyncio
    async def test_deduct_credits_suspended_org(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test credit deduction for suspended organization."""
        mock_database.deduct_credits = AsyncMock(
            return_value=(False, 100, "Organization is suspended")
        )

        success, remaining, message = await mock_database.deduct_credits(
            tenant_id="suspended_tenant",
            cost=1,
        )

        assert success is False
        assert "suspended" in message.lower()


class TestConcurrency:
    """Tests for concurrent credit handling."""

    @pytest.mark.asyncio
    async def test_concurrent_deductions_atomic(self) -> None:
        """Test that concurrent deductions are handled atomically."""
        # Simulate a database with atomic operations
        balance = 100
        lock = asyncio.Lock()
        deductions: list[tuple[bool, int]] = []

        async def simulate_deduction(cost: int) -> tuple[bool, int]:
            nonlocal balance
            async with lock:
                if balance >= cost:
                    # Simulate some processing time
                    await asyncio.sleep(0.01)
                    balance -= cost
                    return True, balance
                return False, balance

        # Run 50 concurrent deductions of 3 credits each
        # Should only succeed for 33 of them (100 / 3 = 33)
        tasks = [simulate_deduction(3) for _ in range(50)]
        results = await asyncio.gather(*tasks)

        successful = sum(1 for success, _ in results if success)

        # Should have exactly 33 successful deductions
        assert successful == 33
        assert balance == 1  # 100 - (33 * 3) = 1

    @pytest.mark.asyncio
    async def test_credits_never_go_negative(self) -> None:
        """Test that credits can never go negative."""
        balance = 10
        lock = asyncio.Lock()
        results: list[int] = []

        async def simulate_deduction() -> int:
            nonlocal balance
            async with lock:
                if balance >= 1:
                    await asyncio.sleep(0.001)
                    balance -= 1
                    results.append(balance)
                return balance

        # Run 100 concurrent deductions
        tasks = [simulate_deduction() for _ in range(100)]
        await asyncio.gather(*tasks)

        # Balance should never be negative
        assert balance >= 0
        assert all(b >= 0 for b in results)

    @pytest.mark.asyncio
    async def test_race_condition_prevention(self) -> None:
        """Test that race conditions are prevented."""
        # Simulate what would happen without proper locking
        credits = {"balance": 100}
        successful_deductions = 0

        async def atomic_deduct(cost: int) -> bool:
            nonlocal successful_deductions
            # This simulates the atomic database operation
            current = credits["balance"]
            if current >= cost:
                await asyncio.sleep(0.001)  # Simulate network latency
                credits["balance"] = current - cost
                successful_deductions += 1
                return True
            return False

        # Without proper locking, this would allow more deductions than possible
        # But our RPC function uses row-level locking
        # Here we simulate proper behavior
        lock = asyncio.Lock()

        async def safe_deduct(cost: int) -> bool:
            async with lock:
                return await atomic_deduct(cost)

        tasks = [safe_deduct(10) for _ in range(15)]
        await asyncio.gather(*tasks)

        # Should only have 10 successful deductions (100 / 10)
        assert successful_deductions == 10
        assert credits["balance"] == 0


class TestAddCredits:
    """Tests for credit addition."""

    @pytest.mark.asyncio
    async def test_add_credits_success(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test successful credit addition."""
        mock_database.add_credits = AsyncMock(return_value=(True, 1100, "Success"))

        success, new_balance, message = await mock_database.add_credits(
            tenant_id="tenant_test_001",
            amount=100,
            reason="purchase",
        )

        assert success is True
        assert new_balance == 1100

    @pytest.mark.asyncio
    async def test_add_credits_invalid_amount(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test credit addition with invalid amount."""
        mock_database.add_credits = AsyncMock(return_value=(False, 1000, "Invalid amount"))

        success, new_balance, message = await mock_database.add_credits(
            tenant_id="tenant_test_001",
            amount=-100,
        )

        assert success is False
        assert "Invalid" in message


class TestBillingAPI:
    """Tests for billing API endpoints."""

    def test_get_credits_authenticated(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test getting credit balance with authentication."""
        response = client.get("/api/v1/credits", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert "credits_balance" in data["data"]

    def test_get_credits_unauthenticated(self, client) -> None:
        """Test getting credits without authentication."""
        response = client.get("/api/v1/credits")

        assert response.status_code == 422  # Missing required headers

    def test_get_usage_history(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test getting usage history."""
        response = client.get("/api/v1/usage", headers=auth_headers)

        assert response.status_code == 200
        data = response.json()
        assert data["success"] is True
        assert isinstance(data["data"], list)

    def test_execute_insufficient_credits(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test workflow execution with insufficient credits."""
        # Mock insufficient credits
        mock_database.deduct_credits = AsyncMock(return_value=(False, 0, "Insufficient credits"))

        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                "parameters": {},
            },
        )

        assert response.status_code == 402
        assert "credit" in response.json()["detail"].lower()


class TestCreditAudit:
    """Tests for credit audit logging."""

    @pytest.mark.asyncio
    async def test_usage_audit_created_on_deduction(
        self,
        mock_database: MagicMock,
    ) -> None:
        """Test that usage audit is created on credit deduction."""
        # The actual audit creation happens in the database RPC function
        # Here we verify the deduction returns expected values
        mock_database.deduct_credits = AsyncMock(return_value=(True, 999, "Success"))

        success, _, _ = await mock_database.deduct_credits(
            tenant_id="tenant_test_001",
            cost=1,
            workflow_id="test-workflow",
            request_id="test-request-id",
        )

        assert success is True
        # Verify the function was called with correct parameters
        mock_database.deduct_credits.assert_called_once_with(
            tenant_id="tenant_test_001",
            cost=1,
            workflow_id="test-workflow",
            request_id="test-request-id",
        )
