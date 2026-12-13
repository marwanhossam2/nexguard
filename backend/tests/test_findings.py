"""Authorization tests for normalized findings."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_list_findings_unauthenticated():
    response = client.get("/api/v1/findings/")
    assert response.status_code == 401


def test_review_finding_unauthenticated():
    response = client.patch(
        "/api/v1/findings/1",
        json={"status": "verified", "review_notes": "Validated by analyst"},
    )
    assert response.status_code == 401
