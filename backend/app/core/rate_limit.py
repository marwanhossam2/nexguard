"""In-memory request rate limiting.

This is intentionally dependency-free. It protects a single API process and is
suitable for the current Docker Compose deployment. A multi-replica deployment
should replace the bucket store with Redis or an API gateway policy.
"""

from collections import deque
from threading import Lock
from time import monotonic
from typing import Deque, Dict

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.core.config import settings

_buckets: Dict[str, Deque[float]] = {}
_buckets_lock = Lock()
_MAX_TRACKED_KEYS = 10_000


def reset_rate_limits() -> None:
    """Clear all buckets. Used by tests and administrative tooling."""
    with _buckets_lock:
        _buckets.clear()


def _client_address(request: Request) -> str:
    if request.client is None:
        return "unknown"
    return request.client.host


def _is_limited(key: str, limit: int, window_seconds: int) -> bool:
    now = monotonic()
    cutoff = now - window_seconds

    with _buckets_lock:
        bucket = _buckets.get(key)
        if bucket is None:
            bucket = deque()
            _buckets[key] = bucket

        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= limit:
            return True

        bucket.append(now)

        if len(_buckets) > _MAX_TRACKED_KEYS:
            for stale_key in [k for k, v in _buckets.items() if not v]:
                _buckets.pop(stale_key, None)

        return False


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Apply a stricter budget to authentication endpoints."""

    async def dispatch(self, request: Request, call_next):
        if not settings.RATE_LIMIT_ENABLED:
            return await call_next(request)

        path = request.url.path
        if not path.startswith("/api/"):
            return await call_next(request)

        is_auth = path.startswith("/api/v1/auth/")
        limit = (
            settings.AUTH_RATE_LIMIT_REQUESTS
            if is_auth
            else settings.RATE_LIMIT_REQUESTS
        )
        scope = "auth" if is_auth else "api"
        key = f"{_client_address(request)}:{scope}"

        if _is_limited(key, limit, settings.RATE_LIMIT_WINDOW_SECONDS):
            return JSONResponse(
                status_code=429,
                content={"detail": "Too many requests. Please try again later."},
                headers={"Retry-After": str(settings.RATE_LIMIT_WINDOW_SECONDS)},
            )

        return await call_next(request)
