"""
Cryptography Utilities

Provides secure encryption, hashing, and signature verification
for the Sentinel-Gate system.

Security Features:
- AES-256-GCM encryption for tenant secrets
- SHA-256 hashing for API keys
- HMAC-SHA256 for request signatures
- Constant-time comparison to prevent timing attacks
"""

import base64
import hashlib
import hmac
import os
import secrets
from datetime import UTC, datetime

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_api_key(prefix: str = "sg") -> str:
    """
    Generate a secure random API key.

    Format: {prefix}_{32 random hex characters}
    Example: sg_a1b2c3d4e5f6789012345678901234567890abcd

    Args:
        prefix: Key prefix for identification

    Returns:
        str: Generated API key
    """
    random_part = secrets.token_hex(32)
    return f"{prefix}_{random_part}"


def compute_api_key_hash(api_key: str, salt: str | None = None) -> str:
    """
    Compute SHA-256 hash of an API key.

    For storage in the database. Never store plain text API keys.

    Args:
        api_key: The plain text API key
        salt: Optional salt for additional security

    Returns:
        str: Hexadecimal hash of the API key
    """
    if salt:
        data = f"{salt}:{api_key}"
    else:
        data = api_key
    return hashlib.sha256(data.encode()).hexdigest()


def verify_api_key(api_key: str, stored_hash: str, salt: str | None = None) -> bool:
    """
    Verify an API key against its stored hash.

    Uses constant-time comparison to prevent timing attacks.

    Args:
        api_key: The plain text API key to verify
        stored_hash: The stored hash to compare against
        salt: Optional salt used during hashing

    Returns:
        bool: True if the API key matches, False otherwise
    """
    computed_hash = compute_api_key_hash(api_key, salt)
    return secrets.compare_digest(computed_hash, stored_hash)


def encrypt_value(plaintext: str, encryption_key: str) -> str:
    """
    Encrypt a value using AES-256-GCM.

    The encryption key must be exactly 32 bytes (256 bits).
    Returns a base64-encoded string containing IV + ciphertext + tag.

    Args:
        plaintext: The value to encrypt
        encryption_key: 32-byte (256-bit) encryption key

    Returns:
        str: Base64-encoded encrypted value (format: iv:ciphertext:tag)

    Raises:
        ValueError: If encryption key is invalid
    """
    # Derive a 32-byte key from the provided key
    key_bytes = hashlib.sha256(encryption_key.encode()).digest()

    # Generate random 12-byte IV (recommended for GCM)
    iv = os.urandom(12)

    # Create AESGCM cipher
    aesgcm = AESGCM(key_bytes)

    # Encrypt (GCM automatically appends authentication tag)
    ciphertext = aesgcm.encrypt(iv, plaintext.encode(), None)

    # Encode and format: base64(iv):base64(ciphertext)
    iv_b64 = base64.b64encode(iv).decode()
    ct_b64 = base64.b64encode(ciphertext).decode()

    return f"{iv_b64}:{ct_b64}"


def decrypt_value(encrypted_value: str, encryption_key: str) -> str:
    """
    Decrypt a value encrypted with AES-256-GCM.

    Args:
        encrypted_value: Base64-encoded encrypted value (format: iv:ciphertext)
        encryption_key: The same key used for encryption

    Returns:
        str: Decrypted plaintext value

    Raises:
        ValueError: If decryption fails or data is tampered
    """
    try:
        # Derive the same key
        key_bytes = hashlib.sha256(encryption_key.encode()).digest()

        # Parse the encrypted value
        parts = encrypted_value.split(":")
        if len(parts) != 2:
            raise ValueError("Invalid encrypted value format")

        iv = base64.b64decode(parts[0])
        ciphertext = base64.b64decode(parts[1])

        # Create cipher and decrypt
        aesgcm = AESGCM(key_bytes)
        plaintext = aesgcm.decrypt(iv, ciphertext, None)

        return plaintext.decode()
    except Exception as e:
        raise ValueError(f"Decryption failed: {e!s}") from e


def verify_hmac_signature(
    signature: str,
    timestamp: str,
    method: str,
    path: str,
    body: bytes,
    secret_key: str,
    max_age_seconds: int = 300,
) -> tuple[bool, str]:
    """
    Verify HMAC-SHA256 request signature.

    Reconstructs the payload and verifies the signature.
    Also checks for replay attacks by validating timestamp age.

    Payload format: {timestamp}.{method}.{path}.{body}

    Args:
        signature: The X-Signature header value
        timestamp: The X-Timestamp header value (Unix timestamp)
        method: HTTP method (GET, POST, etc.)
        path: Request path
        body: Request body bytes
        secret_key: The organization's secret key
        max_age_seconds: Maximum age for valid signatures

    Returns:
        Tuple[bool, str]: (is_valid, error_message)
    """
    # Validate timestamp format
    try:
        request_timestamp = int(timestamp)
    except (ValueError, TypeError):
        return False, "Invalid timestamp format"

    # Check for replay attack (request too old)
    current_timestamp = int(datetime.now(UTC).timestamp())
    age = current_timestamp - request_timestamp

    if age > max_age_seconds:
        return False, f"Request expired (age: {age}s, max: {max_age_seconds}s)"

    if age < -60:  # Allow 60 seconds clock skew into the future
        return False, "Request timestamp is in the future"

    # Reconstruct the payload
    # Format: timestamp.METHOD.path.body_hash
    body_hash = hashlib.sha256(body).hexdigest() if body else ""
    payload = f"{timestamp}.{method.upper()}.{path}.{body_hash}"

    # Compute expected signature
    expected_signature = hmac.new(secret_key.encode(), payload.encode(), hashlib.sha256).hexdigest()

    # Constant-time comparison
    if not secrets.compare_digest(signature, expected_signature):
        return False, "Invalid signature"

    return True, ""


def generate_request_fingerprint(
    ip_address: str, user_agent: str, date: datetime | None = None
) -> str:
    """
    Generate a fingerprint for request tracking.

    Used for detecting distributed attacks and rate limiting.

    Args:
        ip_address: Client IP address
        user_agent: Client User-Agent header
        date: Date for fingerprint (defaults to today)

    Returns:
        str: SHA-256 hash fingerprint
    """
    if date is None:
        date = datetime.now(UTC)

    date_str = date.strftime("%Y-%m-%d")
    data = f"{ip_address}:{user_agent}:{date_str}"

    return hashlib.sha256(data.encode()).hexdigest()


def generate_encryption_key() -> str:
    """
    Generate a secure encryption key for AES-256.

    Returns:
        str: 64-character hexadecimal key (32 bytes)
    """
    return secrets.token_hex(32)


def generate_internal_secret() -> str:
    """
    Generate a secure internal secret for service-to-service auth.

    Returns:
        str: 64-character hexadecimal secret
    """
    return secrets.token_hex(32)
