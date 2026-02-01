"""
Security Tests

Tests for authentication, authorization, signature verification,
XSS prevention, and security middleware.
"""

import hashlib
import hmac
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.schemas import (
    contains_dangerous_content,
    sanitize_dict,
    sanitize_string,
)
from app.utils.crypto import (
    compute_api_key_hash,
    decrypt_value,
    encrypt_value,
    generate_api_key,
    generate_request_fingerprint,
    verify_api_key,
    verify_hmac_signature,
)


class TestAuthentication:
    """Tests for API key authentication."""

    def test_valid_api_key_authentication(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test successful authentication with valid credentials."""
        response = client.get("/api/v1/credits", headers=auth_headers)

        assert response.status_code == 200

    def test_missing_tenant_id(
        self,
        client,
        test_api_key: str,
    ) -> None:
        """Test authentication fails without tenant ID."""
        response = client.get(
            "/api/v1/credits",
            headers={"X-API-Key": test_api_key},
        )

        assert response.status_code == 422

    def test_missing_api_key(
        self,
        client,
        test_tenant_id: str,
    ) -> None:
        """Test authentication fails without API key."""
        response = client.get(
            "/api/v1/credits",
            headers={"X-Tenant-ID": test_tenant_id},
        )

        assert response.status_code == 422

    def test_invalid_api_key(
        self,
        client,
        test_tenant_id: str,
        mock_database: MagicMock,
    ) -> None:
        """Test authentication fails with invalid API key."""
        mock_database.verify_organization_credentials = AsyncMock(
            return_value=(False, None, "Invalid API key")
        )

        response = client.get(
            "/api/v1/credits",
            headers={
                "X-Tenant-ID": test_tenant_id,
                "X-API-Key": "invalid_key",
            },
        )

        assert response.status_code == 401

    def test_invalid_tenant_id(
        self,
        client,
        test_api_key: str,
        mock_database: MagicMock,
    ) -> None:
        """Test authentication fails with invalid tenant ID."""
        mock_database.verify_organization_credentials = AsyncMock(
            return_value=(False, None, "Organization not found")
        )

        response = client.get(
            "/api/v1/credits",
            headers={
                "X-Tenant-ID": "invalid_tenant",
                "X-API-Key": test_api_key,
            },
        )

        assert response.status_code == 401


class TestAPIKeyManagement:
    """Tests for API key hashing and verification."""

    def test_api_key_generation(self) -> None:
        """Test API key generation format."""
        key = generate_api_key(prefix="sg")

        assert key.startswith("sg_")
        assert len(key) == 67  # "sg_" + 64 hex chars

    def test_api_key_hashing(self) -> None:
        """Test API key hashing."""
        api_key = "sg_test_key_12345"
        hash1 = compute_api_key_hash(api_key)
        hash2 = compute_api_key_hash(api_key)

        # Same key should produce same hash
        assert hash1 == hash2
        # Hash should be SHA-256 (64 hex chars)
        assert len(hash1) == 64

    def test_api_key_hashing_with_salt(self) -> None:
        """Test API key hashing with salt."""
        api_key = "sg_test_key_12345"
        salt = "random_salt"

        hash_with_salt = compute_api_key_hash(api_key, salt)
        hash_without_salt = compute_api_key_hash(api_key)

        # Different hashes with/without salt
        assert hash_with_salt != hash_without_salt

    def test_api_key_verification(self) -> None:
        """Test API key verification."""
        api_key = "sg_test_key_12345"
        stored_hash = compute_api_key_hash(api_key)

        assert verify_api_key(api_key, stored_hash) is True
        assert verify_api_key("wrong_key", stored_hash) is False


class TestSignatureVerification:
    """Tests for HMAC signature verification."""

    def test_valid_signature(self) -> None:
        """Test verification with valid signature."""
        secret_key = "test_secret_key"
        timestamp = str(int(time.time()))
        method = "POST"
        path = "/api/v1/execute"
        body = b'{"workflow_id": "test"}'

        # Create valid signature
        body_hash = hashlib.sha256(body).hexdigest()
        payload = f"{timestamp}.{method}.{path}.{body_hash}"
        signature = hmac.new(secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()

        is_valid, error = verify_hmac_signature(
            signature=signature,
            timestamp=timestamp,
            method=method,
            path=path,
            body=body,
            secret_key=secret_key,
        )

        assert is_valid is True
        assert error == ""

    def test_invalid_signature(self) -> None:
        """Test rejection of invalid signature."""
        is_valid, error = verify_hmac_signature(
            signature="invalid_signature",
            timestamp=str(int(time.time())),
            method="POST",
            path="/api/v1/execute",
            body=b"{}",
            secret_key="secret",
        )

        assert is_valid is False
        assert "Invalid signature" in error

    def test_expired_timestamp(self) -> None:
        """Test rejection of expired timestamp (replay attack)."""
        secret_key = "test_secret"
        # Timestamp from 10 minutes ago
        old_timestamp = str(int(time.time()) - 600)

        is_valid, error = verify_hmac_signature(
            signature="any_signature",
            timestamp=old_timestamp,
            method="POST",
            path="/api/v1/execute",
            body=b"{}",
            secret_key=secret_key,
            max_age_seconds=300,
        )

        assert is_valid is False
        assert "expired" in error.lower()

    def test_future_timestamp(self) -> None:
        """Test rejection of future timestamp."""
        # Timestamp 2 minutes in the future
        future_timestamp = str(int(time.time()) + 120)

        is_valid, error = verify_hmac_signature(
            signature="any_signature",
            timestamp=future_timestamp,
            method="POST",
            path="/api/v1/execute",
            body=b"{}",
            secret_key="secret",
        )

        assert is_valid is False
        assert "future" in error.lower()

    def test_invalid_timestamp_format(self) -> None:
        """Test rejection of non-numeric timestamp."""
        is_valid, error = verify_hmac_signature(
            signature="any_signature",
            timestamp="not_a_number",
            method="POST",
            path="/api/v1/execute",
            body=b"{}",
            secret_key="secret",
        )

        assert is_valid is False
        assert "Invalid timestamp" in error


class TestXSSPrevention:
    """Tests for XSS attack prevention."""

    def test_sanitize_script_tag(self) -> None:
        """Test that script tags are removed."""
        dangerous = '<script>alert("xss")</script>'
        sanitized = sanitize_string(dangerous)

        assert "<script>" not in sanitized
        assert "alert" in sanitized  # Text content remains

    def test_sanitize_iframe(self) -> None:
        """Test that iframe tags are removed."""
        dangerous = '<iframe src="evil.com"></iframe>'
        sanitized = sanitize_string(dangerous)

        assert "<iframe" not in sanitized

    def test_sanitize_event_handlers(self) -> None:
        """Test that event handlers are detected."""
        dangerous = '<img src="x" onerror="alert(1)">'

        assert contains_dangerous_content(dangerous) is True

    def test_sanitize_javascript_url(self) -> None:
        """Test that javascript: URLs are detected."""
        dangerous = "javascript:alert(1)"

        assert contains_dangerous_content(dangerous) is True

    def test_sanitize_nested_dict(self) -> None:
        """Test sanitization of nested dictionaries."""
        data = {
            "name": "<script>evil</script>",
            "nested": {
                "value": "<iframe>bad</iframe>",
            },
            "list": ["<script>test</script>", "normal"],
        }

        sanitized = sanitize_dict(data)

        assert "<script>" not in sanitized["name"]
        assert "<iframe>" not in sanitized["nested"]["value"]
        assert "<script>" not in sanitized["list"][0]

    def test_xss_in_workflow_parameters(
        self,
        client,
        auth_headers: dict,
    ) -> None:
        """Test XSS payload in workflow parameters is rejected."""
        response = client.post(
            "/api/v1/execute",
            headers=auth_headers,
            json={
                "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                "parameters": {
                    "message": '<script>alert("xss")</script>',
                },
            },
        )

        # Should be rejected due to dangerous content
        assert response.status_code == 422

    def test_safe_parameters_accepted(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
    ) -> None:
        """Test that safe parameters are accepted."""
        with patch("httpx.AsyncClient.post") as mock_post:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.json.return_value = {"success": True}
            mock_post.return_value = mock_response

            response = client.post(
                "/api/v1/execute",
                headers=auth_headers,
                json={
                    "workflow_id": "550e8400-e29b-41d4-a716-446655440000",
                    "parameters": {
                        "message": "Hello, World!",
                        "number": 42,
                    },
                },
            )

            assert response.status_code == 200


class TestEncryption:
    """Tests for encryption utilities."""

    def test_encrypt_decrypt_roundtrip(self) -> None:
        """Test encryption and decryption."""
        key = "test-encryption-key-32-characters"
        plaintext = "secret_api_key_value"

        encrypted = encrypt_value(plaintext, key)
        decrypted = decrypt_value(encrypted, key)

        assert decrypted == plaintext
        assert encrypted != plaintext

    def test_different_keys_produce_different_ciphertext(self) -> None:
        """Test that different keys produce different ciphertext."""
        plaintext = "test_value"

        encrypted1 = encrypt_value(plaintext, "key1")
        encrypted2 = encrypt_value(plaintext, "key2")

        assert encrypted1 != encrypted2

    def test_decrypt_with_wrong_key_fails(self) -> None:
        """Test that decryption with wrong key fails."""
        encrypted = encrypt_value("secret", "correct_key")

        with pytest.raises(ValueError):
            decrypt_value(encrypted, "wrong_key")

    def test_encrypted_format(self) -> None:
        """Test encrypted value format."""
        encrypted = encrypt_value("test", "key")

        # Should be base64(iv):base64(ciphertext)
        parts = encrypted.split(":")
        assert len(parts) == 2


class TestRequestFingerprinting:
    """Tests for request fingerprinting."""

    def test_fingerprint_generation(self) -> None:
        """Test fingerprint generation."""
        fingerprint = generate_request_fingerprint(
            ip_address="192.168.1.1",
            user_agent="Mozilla/5.0",
        )

        # Should be a SHA-256 hash
        assert len(fingerprint) == 64

    def test_same_inputs_same_fingerprint(self) -> None:
        """Test consistent fingerprint for same inputs."""
        from datetime import datetime

        date = datetime(2024, 1, 1)

        fp1 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)
        fp2 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)

        assert fp1 == fp2

    def test_different_inputs_different_fingerprint(self) -> None:
        """Test different fingerprint for different inputs."""
        from datetime import datetime

        date = datetime(2024, 1, 1)

        fp1 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)
        fp2 = generate_request_fingerprint("192.168.1.2", "Mozilla", date)

        assert fp1 != fp2


class TestSecurityHeaders:
    """Tests for security headers in responses."""

    def test_security_headers_present(self, client) -> None:
        """Test that security headers are present in responses."""
        response = client.get("/health")

        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert response.headers.get("X-XSS-Protection") == "1; mode=block"

    def test_request_id_header(self, client) -> None:
        """Test that request ID is returned."""
        response = client.get("/health")

        assert "X-Request-ID" in response.headers
        # Should be a UUID
        assert len(response.headers["X-Request-ID"]) == 36


class TestOrganizationStatus:
    """Tests for organization status checks."""

    def test_suspended_org_rejected(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
        test_org_data: dict,
    ) -> None:
        """Test that suspended organizations are rejected."""
        suspended_org = {**test_org_data, "status": "suspended"}
        mock_database.verify_organization_credentials = AsyncMock(
            return_value=(True, suspended_org, "")
        )

        response = client.get("/api/v1/credits", headers=auth_headers)

        assert response.status_code == 403
        assert "suspended" in response.json()["detail"].lower()

    def test_pending_org_rejected(
        self,
        client,
        auth_headers: dict,
        mock_database: MagicMock,
        test_org_data: dict,
    ) -> None:
        """Test that pending organizations are rejected."""
        pending_org = {**test_org_data, "status": "pending"}
        mock_database.verify_organization_credentials = AsyncMock(
            return_value=(True, pending_org, "")
        )

        response = client.get("/api/v1/credits", headers=auth_headers)

        assert response.status_code == 403
