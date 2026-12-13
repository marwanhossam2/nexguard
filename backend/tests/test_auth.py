"""Authentication tests for NexGuard backend."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_health_check():
    """Test the health check endpoint."""
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"


def test_root_endpoint():
    """Test the root endpoint."""
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert "message" in data
    assert "NexGuard" in data["message"]


def test_openapi_docs():
    """Test that OpenAPI documentation is available."""
    response = client.get("/api/v1/openapi.json")
    assert response.status_code == 200