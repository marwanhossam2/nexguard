"""Rate limiting tests."""

from app.core.config import settings
from app.core.rate_limit import reset_rate_limits


def test_authentication_rate_limit(client, monkeypatch):
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", True)
    monkeypatch.setattr(settings, "AUTH_RATE_LIMIT_REQUESTS", 2)
    monkeypatch.setattr(settings, "RATE_LIMIT_WINDOW_SECONDS", 60)
    reset_rate_limits()

    try:
        for _ in range(2):
            response = client.post(
                "/api/v1/auth/login",
                data={"username": "missing", "password": "wrong-password"},
            )
            assert response.status_code == 401

        limited = client.post(
            "/api/v1/auth/login",
            data={"username": "missing", "password": "wrong-password"},
        )
        assert limited.status_code == 429
        assert limited.headers["Retry-After"] == "60"
        assert "Too many requests" in limited.json()["detail"]
    finally:
        reset_rate_limits()
