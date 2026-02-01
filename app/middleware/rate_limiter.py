"""
Rate Limiting Middleware

Redis-based sliding window rate limiter with per-tenant limits.
Prevents abuse and ensures fair resource allocation.
"""

import time

import redis.asyncio as redis
from redis.asyncio import Redis

from app.config import get_settings
from app.utils.logging import get_logger

logger = get_logger(__name__)


class RateLimiter:
    """
    Redis-based rate limiter with sliding window algorithm.

    Features:
    - Per-tenant rate limiting
    - Configurable limits per tenant
    - Sliding window for accurate rate limiting
    - Graceful degradation if Redis is unavailable
    """

    def __init__(self, redis_client: Redis) -> None:
        """
        Initialize the rate limiter.

        Args:
            redis_client: Async Redis client instance
        """
        self._redis = redis_client
        self._window_size = 60  # 1 minute window

    async def is_allowed(self, tenant_id: str, limit: int, cost: int = 1) -> tuple[bool, int, int]:
        """
        Check if a request is allowed under the rate limit.

        Uses a sliding window counter algorithm for accuracy.

        Args:
            tenant_id: Tenant identifier
            limit: Maximum requests per minute
            cost: Cost of this request (default 1)

        Returns:
            Tuple of (is_allowed, remaining, retry_after_seconds)
        """
        if limit <= 0:
            return True, 0, 0

        key = self._make_key(tenant_id)
        current_time = int(time.time())
        window_start = current_time - self._window_size

        try:
            # Use Redis pipeline for atomic operations
            async with self._redis.pipeline(transaction=True) as pipe:
                # Remove expired entries
                await pipe.zremrangebyscore(key, 0, window_start)

                # Count current entries
                await pipe.zcard(key)

                # Execute pipeline
                results = await pipe.execute()
                current_count = results[1]

            remaining = max(0, limit - current_count)

            if current_count + cost > limit:
                # Calculate retry-after
                oldest = await self._redis.zrange(key, 0, 0, withscores=True)
                if oldest:
                    retry_after = int(oldest[0][1]) + self._window_size - current_time
                else:
                    retry_after = self._window_size

                logger.warning(
                    "Rate limit exceeded", tenant_id=tenant_id, current=current_count, limit=limit
                )

                return False, remaining, max(1, retry_after)

            # Add this request to the window
            await self._redis.zadd(key, {str(current_time): current_time})

            # Set expiry on the key
            await self._redis.expire(key, self._window_size + 10)

            return True, remaining - cost, 0

        except redis.RedisError as e:
            # Graceful degradation - allow request if Redis fails
            logger.error(
                "Rate limiter Redis error - allowing request", tenant_id=tenant_id, error=str(e)
            )
            return True, limit, 0

    async def get_usage(self, tenant_id: str) -> int:
        """
        Get current usage count for a tenant.

        Args:
            tenant_id: Tenant identifier

        Returns:
            Current request count in the window
        """
        key = self._make_key(tenant_id)
        current_time = int(time.time())
        window_start = current_time - self._window_size

        try:
            # Remove expired and count
            await self._redis.zremrangebyscore(key, 0, window_start)
            return await self._redis.zcard(key)
        except redis.RedisError:
            return 0

    async def reset(self, tenant_id: str) -> None:
        """
        Reset rate limit counter for a tenant.

        Args:
            tenant_id: Tenant identifier
        """
        key = self._make_key(tenant_id)
        try:
            await self._redis.delete(key)
        except redis.RedisError as e:
            logger.warning("Failed to reset rate limit", tenant_id=tenant_id, error=str(e))

    def _make_key(self, tenant_id: str) -> str:
        """
        Generate Redis key for rate limiting.

        Args:
            tenant_id: Tenant identifier

        Returns:
            Redis key string
        """
        return f"rate_limit:{tenant_id}"


class IPRateLimiter:
    """
    IP-based rate limiter for unauthenticated endpoints.

    Provides protection against brute force attacks.
    """

    def __init__(self, redis_client: Redis) -> None:
        """
        Initialize the IP rate limiter.

        Args:
            redis_client: Async Redis client instance
        """
        self._redis = redis_client
        self._window_size = 60  # 1 minute
        self._default_limit = 30  # Requests per minute per IP

    async def is_allowed(
        self, ip_address: str, endpoint: str, limit: int | None = None
    ) -> tuple[bool, int]:
        """
        Check if an IP is allowed to make a request.

        Args:
            ip_address: Client IP address
            endpoint: API endpoint (for granular limiting)
            limit: Custom limit (optional)

        Returns:
            Tuple of (is_allowed, remaining_requests)
        """
        effective_limit = limit or self._default_limit
        key = f"ip_rate:{ip_address}:{endpoint}"
        current_time = int(time.time())
        window_start = current_time - self._window_size

        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                await pipe.zremrangebyscore(key, 0, window_start)
                await pipe.zcard(key)
                results = await pipe.execute()
                current_count = results[1]

            remaining = max(0, effective_limit - current_count)

            if current_count >= effective_limit:
                return False, 0

            await self._redis.zadd(key, {str(current_time): current_time})
            await self._redis.expire(key, self._window_size + 10)

            return True, remaining - 1

        except redis.RedisError as e:
            logger.error("IP rate limiter error", ip=ip_address, error=str(e))
            return True, effective_limit


# Redis connection pool
_redis_pool: Redis | None = None


async def init_redis() -> Redis:
    """
    Initialize Redis connection pool.

    Returns:
        Redis: Async Redis client
    """
    global _redis_pool

    if _redis_pool is None:
        settings = get_settings()

        # Parse Redis URL and add password if needed
        redis_url = settings.redis_url

        _redis_pool = redis.from_url(
            redis_url,
            encoding="utf-8",
            decode_responses=True,
            max_connections=20,
            socket_timeout=5.0,
            socket_connect_timeout=5.0,
        )

        # Test connection
        try:
            await _redis_pool.ping()
            logger.info("Redis connection established")
        except redis.RedisError as e:
            logger.error("Failed to connect to Redis", error=str(e))
            raise

    return _redis_pool


async def close_redis() -> None:
    """Close Redis connection pool."""
    global _redis_pool

    if _redis_pool:
        await _redis_pool.close()
        _redis_pool = None
        logger.info("Redis connection closed")


def get_rate_limiter() -> RateLimiter:
    """
    Get rate limiter instance.

    Returns:
        RateLimiter: Rate limiter instance

    Raises:
        RuntimeError: If Redis is not initialized
    """
    if _redis_pool is None:
        raise RuntimeError("Redis not initialized. Call init_redis() first.")

    return RateLimiter(_redis_pool)


def get_ip_rate_limiter() -> IPRateLimiter:
    """
    Get IP rate limiter instance.

    Returns:
        IPRateLimiter: IP rate limiter instance

    Raises:
        RuntimeError: If Redis is not initialized
    """
    if _redis_pool is None:
        raise RuntimeError("Redis not initialized. Call init_redis() first.")

    return IPRateLimiter(_redis_pool)
