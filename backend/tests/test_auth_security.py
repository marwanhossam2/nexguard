"""JWT handling and login security tests."""

import pytest
from jose import jwt

from app.core.config import settings
from app.core.security import create_access_token, create_refresh_token
from tests.helpers import (
    TEST_PASSWORD,
    auth_headers,
    create_role,
    create_tenant,
    create_user,
    refresh_payload,
)


@pytest.fixture
def active_user(db_session):
    tenant = create_tenant(db_session, "Auth Tenant", "auth-tenant")
    role = create_role(db_session, tenant, "Auditor", {"assets": {"read"}})
    user = create_user(db_session, tenant, role, "auth-user")
    db_session.commit()
    return user


def test_login_returns_typed_tokens(client, active_user):
    response = client.post(
        "/api/v1/auth/login",
        data={"username": active_user.username, "password": TEST_PASSWORD},
    )
    assert response.status_code == 200
    tokens = response.json()

    access_payload = jwt.decode(
        tokens["access_token"], settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
    )
    refresh_payload_data = jwt.decode(
        tokens["refresh_token"], settings.SECRET_KEY, algorithms=[settings.ALGORITHM]
    )
    assert access_payload["type"] == "access"
    assert refresh_payload_data["type"] == "refresh"

    me = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {tokens['access_token']}"},
    )
    assert me.status_code == 200
    assert me.json()["username"] == active_user.username


def test_login_rejects_bad_password(client, active_user):
    response = client.post(
        "/api/v1/auth/login",
        data={"username": active_user.username, "password": "wrong-password"},
    )
    assert response.status_code == 401


def test_refresh_token_cannot_be_used_as_access_token(client, active_user):
    response = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {create_refresh_token(active_user.username)}"},
    )
    assert response.status_code == 401


def test_access_token_cannot_be_used_to_refresh(client, active_user):
    response = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": create_access_token(active_user.username)},
    )
    assert response.status_code == 401


def test_refresh_token_rotates_tokens(client, active_user):
    response = client.post(
        "/api/v1/auth/refresh",
        json=refresh_payload(active_user),
    )
    assert response.status_code == 200
    tokens = response.json()
    assert tokens["access_token"] != tokens["refresh_token"]


def test_inactive_user_tokens_are_rejected(client, active_user, db_session):
    headers = auth_headers(active_user)

    active_user.is_active = False
    db_session.commit()

    assert client.get("/api/v1/auth/me", headers=headers).status_code == 401
