"""Multi-factor authentication tests (TOTP)."""

import pytest

from app.core.mfa import current_totp
from app.models.user import User
from tests.helpers import (
    TEST_PASSWORD,
    auth_headers,
    create_role,
    create_tenant,
    create_user,
)


@pytest.fixture
def mfa_user(db_session):
    tenant = create_tenant(db_session, "MFA Tenant", "mfa-tenant")
    role = create_role(db_session, tenant, "Auditor", {"users": {"read"}})
    user = create_user(db_session, tenant, role, "mfa-user")
    db_session.commit()
    return user


def _fresh(db_session, user_id: int) -> User:
    db_session.expire_all()
    return db_session.get(User, user_id)


def _enroll(client, user) -> str:
    response = client.post(
        "/api/v1/auth/mfa/setup", headers=auth_headers(user)
    )
    assert response.status_code == 200
    secret = response.json()["secret"]
    assert response.json()["otpauth_uri"].startswith("otpauth://totp/NexGuard:")

    response = client.post(
        "/api/v1/auth/mfa/enable",
        headers=auth_headers(user),
        json={"code": current_totp(secret)},
    )
    assert response.status_code == 200
    assert response.json()["mfa_enabled"] is True
    return secret


def _wrong_code(secret: str) -> str:
    valid = current_totp(secret)
    return "000000" if valid != "000000" else "111111"


def test_enable_requires_confirmation_code(client, db_session, mfa_user):
    response = client.post(
        "/api/v1/auth/mfa/enable",
        headers=auth_headers(mfa_user),
        json={"code": "123456"},
    )
    assert response.status_code == 400
    assert "setup" in response.json()["detail"].lower()


def test_mfa_setup_and_enable(client, db_session, mfa_user):
    secret = _enroll(client, mfa_user)

    user = _fresh(db_session, mfa_user.id)
    assert user.mfa_enabled is True
    assert user.mfa_secret == secret

    response = client.post(
        "/api/v1/auth/mfa/setup", headers=auth_headers(mfa_user)
    )
    assert response.status_code == 400

    me = client.get("/api/v1/auth/me", headers=auth_headers(mfa_user))
    assert me.status_code == 200
    assert me.json()["mfa_enabled"] is True


def test_login_requires_mfa_once_enabled(client, db_session, mfa_user):
    secret = _enroll(client, mfa_user)

    missing = client.post(
        "/api/v1/auth/login",
        data={"username": mfa_user.username, "password": TEST_PASSWORD},
    )
    assert missing.status_code == 401
    assert missing.json()["detail"] == "MFA code required"
    assert missing.headers["X-MFA-Required"] == "true"

    invalid = client.post(
        "/api/v1/auth/login",
        headers={"X-MFA-Code": _wrong_code(secret)},
        data={"username": mfa_user.username, "password": TEST_PASSWORD},
    )
    assert invalid.status_code == 401
    assert invalid.json()["detail"] == "Invalid MFA code"

    accepted = client.post(
        "/api/v1/auth/login",
        headers={"X-MFA-Code": current_totp(secret)},
        data={"username": mfa_user.username, "password": TEST_PASSWORD},
    )
    assert accepted.status_code == 200
    assert accepted.json()["access_token"]


def test_login_without_mfa_still_works_before_enrollment(client, mfa_user):
    response = client.post(
        "/api/v1/auth/login",
        data={"username": mfa_user.username, "password": TEST_PASSWORD},
    )
    assert response.status_code == 200


def test_disable_mfa_requires_password_and_code(client, db_session, mfa_user):
    secret = _enroll(client, mfa_user)
    headers = auth_headers(mfa_user)

    wrong_password = client.post(
        "/api/v1/auth/mfa/disable",
        headers=headers,
        json={"password": "wrong-password", "code": current_totp(secret)},
    )
    assert wrong_password.status_code == 401

    wrong_code = client.post(
        "/api/v1/auth/mfa/disable",
        headers=headers,
        json={"password": TEST_PASSWORD, "code": _wrong_code(secret)},
    )
    assert wrong_code.status_code == 400

    response = client.post(
        "/api/v1/auth/mfa/disable",
        headers=headers,
        json={"password": TEST_PASSWORD, "code": current_totp(secret)},
    )
    assert response.status_code == 200
    assert response.json()["mfa_enabled"] is False

    user = _fresh(db_session, mfa_user.id)
    assert user.mfa_secret is None

    login = client.post(
        "/api/v1/auth/login",
        data={"username": mfa_user.username, "password": TEST_PASSWORD},
    )
    assert login.status_code == 200


def test_mfa_endpoints_require_authentication(client):
    assert client.post("/api/v1/auth/mfa/setup").status_code == 401
    assert client.post(
        "/api/v1/auth/mfa/enable", json={"code": "123456"}
    ).status_code == 401
    assert client.post(
        "/api/v1/auth/mfa/disable", json={"code": "123456", "password": "x"}
    ).status_code == 401
