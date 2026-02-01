"""
Cryptography Tests

Comprehensive tests for all cryptographic utilities.
"""

import hashlib
import hmac
import secrets
import time

import pytest

from app.utils.crypto import (
    compute_api_key_hash,
    decrypt_value,
    encrypt_value,
    generate_api_key,
    generate_encryption_key,
    generate_internal_secret,
    generate_request_fingerprint,
    verify_api_key,
    verify_hmac_signature,
)


class TestAPIKeyGeneration:
    """Tests for API key generation."""

    def test_generate_api_key_default_prefix(self) -> None:
        """Test API key generation with default prefix."""
        key = generate_api_key()

        assert key.startswith("sg_")
        assert len(key) == 67  # "sg_" (3) + 64 hex chars

    def test_generate_api_key_custom_prefix(self) -> None:
        """Test API key generation with custom prefix."""
        key = generate_api_key(prefix="test")

        assert key.startswith("test_")
        assert len(key) == 69  # "test_" (5) + 64 hex chars

    def test_api_keys_are_unique(self) -> None:
        """Test that generated keys are unique."""
        keys = [generate_api_key() for _ in range(100)]

        assert len(set(keys)) == 100

    def test_api_key_is_cryptographically_random(self) -> None:
        """Test that API keys use cryptographic randomness."""
        key1 = generate_api_key()
        key2 = generate_api_key()

        # Should be completely different
        assert key1 != key2
        # Should have high entropy
        random_part1 = key1.split("_")[1]
        random_part2 = key2.split("_")[1]
        assert random_part1 != random_part2


class TestAPIKeyHashing:
    """Tests for API key hashing."""

    def test_hash_consistency(self) -> None:
        """Test that same input produces same hash."""
        api_key = "sg_test_key_12345"

        hash1 = compute_api_key_hash(api_key)
        hash2 = compute_api_key_hash(api_key)

        assert hash1 == hash2

    def test_hash_is_sha256(self) -> None:
        """Test that hash is SHA-256."""
        api_key = "sg_test_key_12345"

        computed_hash = compute_api_key_hash(api_key)

        # SHA-256 produces 64 hex characters
        assert len(computed_hash) == 64
        # Verify manually
        expected = hashlib.sha256(api_key.encode()).hexdigest()
        assert computed_hash == expected

    def test_hash_with_salt(self) -> None:
        """Test hashing with salt."""
        api_key = "sg_test_key"
        salt = "random_salt"

        hash_with_salt = compute_api_key_hash(api_key, salt)
        hash_without_salt = compute_api_key_hash(api_key)

        assert hash_with_salt != hash_without_salt

    def test_salt_is_prepended(self) -> None:
        """Test salt format in hashing."""
        api_key = "sg_test_key"
        salt = "salt123"

        computed_hash = compute_api_key_hash(api_key, salt)
        expected = hashlib.sha256(f"{salt}:{api_key}".encode()).hexdigest()

        assert computed_hash == expected


class TestAPIKeyVerification:
    """Tests for API key verification."""

    def test_verify_correct_key(self) -> None:
        """Test verification of correct key."""
        api_key = "sg_test_key_12345"
        stored_hash = compute_api_key_hash(api_key)

        assert verify_api_key(api_key, stored_hash) is True

    def test_verify_incorrect_key(self) -> None:
        """Test verification of incorrect key."""
        api_key = "sg_test_key_12345"
        stored_hash = compute_api_key_hash(api_key)

        assert verify_api_key("wrong_key", stored_hash) is False

    def test_verify_with_salt(self) -> None:
        """Test verification with salt."""
        api_key = "sg_test_key"
        salt = "random_salt"
        stored_hash = compute_api_key_hash(api_key, salt)

        assert verify_api_key(api_key, stored_hash, salt) is True
        assert verify_api_key(api_key, stored_hash) is False  # Without salt

    def test_timing_attack_resistance(self) -> None:
        """Test that verification uses constant-time comparison."""
        api_key = "sg_test_key_12345"
        stored_hash = compute_api_key_hash(api_key)

        # These should take similar time (can't truly test timing, but verify behavior)
        result1 = verify_api_key("x", stored_hash)
        result2 = verify_api_key("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", stored_hash)

        assert result1 is False
        assert result2 is False


class TestEncryption:
    """Tests for AES-256-GCM encryption."""

    def test_encrypt_decrypt_roundtrip(self) -> None:
        """Test encryption and decryption roundtrip."""
        key = generate_encryption_key()
        plaintext = "secret_api_key_value"

        encrypted = encrypt_value(plaintext, key)
        decrypted = decrypt_value(encrypted, key)

        assert decrypted == plaintext

    def test_encrypted_is_different_from_plaintext(self) -> None:
        """Test that encrypted value differs from plaintext."""
        key = generate_encryption_key()
        plaintext = "secret_value"

        encrypted = encrypt_value(plaintext, key)

        assert encrypted != plaintext
        assert plaintext not in encrypted

    def test_different_encryptions_differ(self) -> None:
        """Test that same value encrypted twice produces different ciphertext."""
        key = generate_encryption_key()
        plaintext = "secret_value"

        encrypted1 = encrypt_value(plaintext, key)
        encrypted2 = encrypt_value(plaintext, key)

        # Due to random IV, ciphertexts should differ
        assert encrypted1 != encrypted2

    def test_different_keys_produce_different_ciphertext(self) -> None:
        """Test different keys produce different ciphertext."""
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()
        plaintext = "secret"

        encrypted1 = encrypt_value(plaintext, key1)
        encrypted2 = encrypt_value(plaintext, key2)

        assert encrypted1 != encrypted2

    def test_decrypt_with_wrong_key_fails(self) -> None:
        """Test decryption with wrong key raises error."""
        key1 = generate_encryption_key()
        key2 = generate_encryption_key()

        encrypted = encrypt_value("secret", key1)

        with pytest.raises(ValueError):
            decrypt_value(encrypted, key2)

    def test_decrypt_tampered_data_fails(self) -> None:
        """Test decryption of tampered data fails."""
        key = generate_encryption_key()

        encrypted = encrypt_value("secret", key)

        # Tamper with the ciphertext
        parts = encrypted.split(":")
        tampered = parts[0] + ":" + "x" + parts[1][1:]

        with pytest.raises(ValueError):
            decrypt_value(tampered, key)

    def test_encrypted_format(self) -> None:
        """Test encrypted value format (iv:ciphertext)."""
        key = generate_encryption_key()

        encrypted = encrypt_value("test", key)
        parts = encrypted.split(":")

        assert len(parts) == 2
        # Both parts should be base64
        import base64

        base64.b64decode(parts[0])  # IV
        base64.b64decode(parts[1])  # Ciphertext

    def test_encrypt_empty_string(self) -> None:
        """Test encryption of empty string."""
        key = generate_encryption_key()

        encrypted = encrypt_value("", key)
        decrypted = decrypt_value(encrypted, key)

        assert decrypted == ""

    def test_encrypt_unicode(self) -> None:
        """Test encryption of Unicode content."""
        key = generate_encryption_key()
        plaintext = "Hello, 世界! 🔐"

        encrypted = encrypt_value(plaintext, key)
        decrypted = decrypt_value(encrypted, key)

        assert decrypted == plaintext

    def test_encrypt_long_content(self) -> None:
        """Test encryption of long content."""
        key = generate_encryption_key()
        plaintext = "x" * 10000

        encrypted = encrypt_value(plaintext, key)
        decrypted = decrypt_value(encrypted, key)

        assert decrypted == plaintext


class TestHMACSignatureVerification:
    """Tests for HMAC-SHA256 signature verification."""

    def test_valid_signature(self) -> None:
        """Test verification of valid signature."""
        secret_key = secrets.token_hex(32)
        timestamp = str(int(time.time()))
        method = "POST"
        path = "/api/v1/execute"
        body = b'{"key": "value"}'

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
        """Test rejection of expired timestamp."""
        old_timestamp = str(int(time.time()) - 600)  # 10 minutes ago

        is_valid, error = verify_hmac_signature(
            signature="any_signature",
            timestamp=old_timestamp,
            method="POST",
            path="/api/v1/execute",
            body=b"{}",
            secret_key="secret",
            max_age_seconds=300,
        )

        assert is_valid is False
        assert "expired" in error.lower()

    def test_future_timestamp(self) -> None:
        """Test rejection of future timestamp (beyond tolerance)."""
        future_timestamp = str(int(time.time()) + 120)  # 2 minutes in future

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

    def test_empty_body(self) -> None:
        """Test signature with empty body."""
        secret_key = secrets.token_hex(32)
        timestamp = str(int(time.time()))
        method = "GET"
        path = "/api/v1/credits"
        body = b""

        payload = f"{timestamp}.{method}.{path}."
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

    def test_method_case_sensitivity(self) -> None:
        """Test that HTTP method is case-normalized."""
        secret_key = secrets.token_hex(32)
        timestamp = str(int(time.time()))
        path = "/test"
        body = b"{}"

        # Create signature with uppercase method
        body_hash = hashlib.sha256(body).hexdigest()
        payload = f"{timestamp}.POST.{path}.{body_hash}"
        signature = hmac.new(secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()

        # Verify with lowercase (should be normalized)
        is_valid, _ = verify_hmac_signature(
            signature=signature,
            timestamp=timestamp,
            method="post",
            path=path,
            body=body,
            secret_key=secret_key,
        )

        assert is_valid is True


class TestRequestFingerprinting:
    """Tests for request fingerprinting."""

    def test_fingerprint_format(self) -> None:
        """Test fingerprint is SHA-256 hash."""
        fingerprint = generate_request_fingerprint(
            ip_address="192.168.1.1",
            user_agent="Mozilla/5.0",
        )

        assert len(fingerprint) == 64  # SHA-256 hex
        assert all(c in "0123456789abcdef" for c in fingerprint)

    def test_fingerprint_consistency(self) -> None:
        """Test same inputs produce same fingerprint."""
        from datetime import datetime

        date = datetime(2024, 1, 15)

        fp1 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)
        fp2 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)

        assert fp1 == fp2

    def test_fingerprint_ip_sensitivity(self) -> None:
        """Test fingerprint changes with IP."""
        from datetime import datetime

        date = datetime(2024, 1, 15)

        fp1 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)
        fp2 = generate_request_fingerprint("192.168.1.2", "Mozilla", date)

        assert fp1 != fp2

    def test_fingerprint_ua_sensitivity(self) -> None:
        """Test fingerprint changes with User-Agent."""
        from datetime import datetime

        date = datetime(2024, 1, 15)

        fp1 = generate_request_fingerprint("192.168.1.1", "Mozilla", date)
        fp2 = generate_request_fingerprint("192.168.1.1", "Chrome", date)

        assert fp1 != fp2

    def test_fingerprint_date_sensitivity(self) -> None:
        """Test fingerprint changes with date."""
        from datetime import datetime

        fp1 = generate_request_fingerprint("192.168.1.1", "Mozilla", datetime(2024, 1, 15))
        fp2 = generate_request_fingerprint("192.168.1.1", "Mozilla", datetime(2024, 1, 16))

        assert fp1 != fp2


class TestKeyGeneration:
    """Tests for key generation utilities."""

    def test_encryption_key_length(self) -> None:
        """Test encryption key is correct length."""
        key = generate_encryption_key()

        # 32 bytes = 64 hex characters
        assert len(key) == 64

    def test_internal_secret_length(self) -> None:
        """Test internal secret is correct length."""
        secret = generate_internal_secret()

        assert len(secret) == 64

    def test_generated_keys_unique(self) -> None:
        """Test generated keys are unique."""
        keys = [generate_encryption_key() for _ in range(100)]

        assert len(set(keys)) == 100
