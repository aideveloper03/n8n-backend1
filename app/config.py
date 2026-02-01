"""
Application Configuration Module

Centralized configuration management using Pydantic Settings.
All sensitive values are loaded from environment variables.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    All sensitive values use SecretStr to prevent accidental logging.
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # === Application Settings ===
    app_name: str = Field(default="Sentinel-Gate", description="Application name")
    app_env: Literal["development", "staging", "production"] = Field(
        default="production", description="Application environment"
    )
    debug: bool = Field(default=False, description="Debug mode")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="INFO", description="Logging level"
    )

    # === Supabase Configuration ===
    supabase_url: str = Field(..., description="Supabase project URL")
    supabase_key: SecretStr = Field(..., description="Supabase anon/public key")
    supabase_service_role_key: SecretStr = Field(
        ..., description="Supabase service role key (admin access)"
    )

    # === Redis Configuration ===
    redis_url: str = Field(default="redis://localhost:6379/0", description="Redis connection URL")
    redis_password: SecretStr | None = Field(
        default=None, description="Redis password (if required)"
    )

    # === n8n Configuration ===
    n8n_internal_url: str = Field(
        default="http://n8n:5678", description="n8n internal URL (Docker network)"
    )
    n8n_internal_secret: SecretStr = Field(..., description="Shared secret for n8n authentication")
    n8n_timeout_seconds: int = Field(
        default=30, ge=5, le=300, description="n8n request timeout in seconds"
    )

    # === Security Configuration ===
    encryption_key: SecretStr = Field(
        ..., min_length=32, description="Master encryption key for tenant secrets (AES-256)"
    )
    jwt_secret_key: SecretStr = Field(..., min_length=32, description="JWT signing secret key")
    signature_max_age_seconds: int = Field(
        default=300,
        ge=60,
        le=600,
        description="Maximum age for request signatures (replay protection)",
    )

    # === Rate Limiting ===
    default_rate_limit_rpm: int = Field(
        default=60, ge=1, le=10000, description="Default requests per minute limit"
    )

    # === CORS Configuration ===
    cors_origins: list[str] = Field(default=["*"], description="Allowed CORS origins")

    @field_validator("supabase_url")
    @classmethod
    def validate_supabase_url(cls, v: str) -> str:
        """Validate Supabase URL format."""
        if not v.startswith(("http://", "https://")):
            raise ValueError("Supabase URL must start with http:// or https://")
        return v.rstrip("/")

    @field_validator("redis_url")
    @classmethod
    def validate_redis_url(cls, v: str) -> str:
        """Validate Redis URL format."""
        if not v.startswith("redis://"):
            raise ValueError("Redis URL must start with redis://")
        return v

    @field_validator("n8n_internal_url")
    @classmethod
    def validate_n8n_url(cls, v: str) -> str:
        """Validate n8n URL format."""
        if not v.startswith(("http://", "https://")):
            raise ValueError("n8n URL must start with http:// or https://")
        return v.rstrip("/")

    @property
    def is_production(self) -> bool:
        """Check if running in production environment."""
        return self.app_env == "production"

    @property
    def is_development(self) -> bool:
        """Check if running in development environment."""
        return self.app_env == "development"


@lru_cache
def get_settings() -> Settings:
    """
    Get cached application settings.

    Uses LRU cache to prevent re-reading environment variables
    on every settings access.

    Returns:
        Settings: Application settings instance
    """
    return Settings()


# Export settings instance for convenience
settings = get_settings()
