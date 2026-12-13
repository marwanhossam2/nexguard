"""Asset management tests for NexGuard backend."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_list_assets_unauthenticated():
    """Test that listing assets without auth returns 401."""
    response = client.get("/api/v1/assets/")
    assert response.status_code == 401


def test_create_asset_unauthenticated():
    """Test that creating an asset without auth returns 401."""
    response = client.post("/api/v1/assets/", json={"name": "test"})
    assert response.status_code == 401