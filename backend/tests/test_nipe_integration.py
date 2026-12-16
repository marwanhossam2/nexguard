"""Automated tests for NIPE ScopeCompiler, HunterLeadSeeder, ResultIngestor, and API."""

import sqlite3
import subprocess

import pytest

from app.core.config import settings
from app.models.cyber_asset import CyberAsset
from app.models.nipe_job import NipeJob
from app.models.pentest import PentestEngagement
from app.models.scan_observation import ScanObservation
from app.models.security_finding import SecurityFinding
from app.services.nipe_ingestor import ResultIngestor
from app.services.nipe_scope import HunterLeadSeeder, ScopeCompilationError, ScopeCompiler
from app.workers.nipe_worker import claim_next_nipe_job, run_nipe_job
from tests.helpers import auth_headers, create_role, create_tenant, create_user


@pytest.fixture
def nipe_setup(db_session):
    tenant_a = create_tenant(db_session, "NIPE Tenant A", "nipe-a")
    tenant_b = create_tenant(db_session, "NIPE Tenant B", "nipe-b")

    role_a = create_role(
        db_session,
        tenant_a,
        "Pentester",
        {"pentests": {"manage"}, "findings": {"read", "update"}},
    )
    role_b = create_role(
        db_session,
        tenant_b,
        "Pentester",
        {"pentests": {"manage"}, "findings": {"read"}},
    )
    user_a = create_user(db_session, tenant_a, role_a, "nipe-user-a")
    user_b = create_user(db_session, tenant_b, role_b, "nipe-user-b")

    asset_a = CyberAsset(
        name="Lab Web App",
        asset_type="web_app",
        criticality="high",
        classification="confidential",
        network_identifier="10.10.20.5",
        tenant_id=tenant_a.id,
    )
    asset_b = CyberAsset(
        name="Tenant B Host",
        asset_type="server",
        criticality="critical",
        network_identifier="10.99.99.9",
        tenant_id=tenant_b.id,
    )
    db_session.add_all([asset_a, asset_b])
    db_session.flush()

    engagement = PentestEngagement(
        tenant_id=tenant_a.id,
        name="NIPE Lab Assessment",
        authorization_reference="ROE-2026-NIPE-01",
        scope="10.10.20.5",
        status="active",
        created_by=user_a.id,
    )
    db_session.add(engagement)
    db_session.commit()
    return {
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "user_a": user_a,
        "user_b": user_b,
        "asset_a": asset_a,
        "asset_b": asset_b,
        "engagement": engagement,
    }


def test_scope_compiler_fail_closed_validation(db_session, nipe_setup):
    eng = nipe_setup["engagement"]
    compiler = ScopeCompiler()

    # Valid compilation
    doc, eid, scope_hash = compiler.compile(
        db_session,
        eng,
        allowed_ports=[80, 443],
        restricted_endpoints=[{"url": "https://10.10.20.5/api/v1/users", "methods": ["GET"]}],
    )
    assert eid == f"ng-{eng.tenant_id}-{eng.id}"
    assert len(scope_hash) == 64
    entry = doc["engagements"][eid]
    assert entry["status"] == "authorized_limited"
    assert entry["requests_per_second"] == 1.0
    assert entry["allow_mutating_probes"] is False

    # Missing authorization_reference must fail closed
    eng.authorization_reference = "   "
    with pytest.raises(ScopeCompilationError, match="authorization_reference"):
        compiler.compile(db_session, eng)

    # Malformed restricted_endpoint with credentials must fail closed
    eng.authorization_reference = "ROE-2026-NIPE-01"
    with pytest.raises(ScopeCompilationError):
        compiler.compile(
            db_session,
            eng,
            restricted_endpoints=[
                {"url": "https://user:pass@10.10.20.5/login", "methods": ["POST"]}
            ],
        )


def test_hunter_lead_seeder_routes_web_and_infra():
    obs_web = ScanObservation(
        id=1, job_id=1, host="10.10.20.5", port=443, protocol="tcp", state="open", service="https"
    )
    obs_ssh = ScanObservation(
        id=2, job_id=1, host="10.10.20.5", port=22, protocol="tcp", state="open", service="ssh"
    )
    leads = HunterLeadSeeder().build_leads([obs_web, obs_ssh])
    families = {lead["family"] for lead in leads}
    assert {"injection", "access-auth", "api", "infra", "enterprise"}.issubset(families)


def test_nipe_worker_and_ingestor_end_to_end(db_session, nipe_setup, tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "NIPE_WORKSPACES_DIR", str(tmp_path / "runs"))
    monkeypatch.setattr(settings, "AGNTX_HUNTER_DIR", str(tmp_path / "agntx"))

    eng = nipe_setup["engagement"]
    doc, _, scope_hash = ScopeCompiler().compile(db_session, eng)
    job = NipeJob(
        tenant_id=eng.tenant_id,
        engagement_id=eng.id,
        status="pending",
        mode="network_and_web",
        scope_hash=scope_hash,
        scope_json=doc,
        requested_by=nipe_setup["user_a"].id,
    )
    db_session.add(job)
    db_session.commit()

    claimed = claim_next_nipe_job(db_session, job_id=job.id)
    assert claimed is not None and claimed.status == "running"

    def fake_agntx_runner(cmd, *, cwd, env, timeout):
        db_idx = cmd.index("--db") + 1
        db_file = cmd[db_idx]
        conn = sqlite3.connect(db_file)
        conn.executescript(
            """
            CREATE TABLE findings(id TEXT PRIMARY KEY, engagement_id TEXT, task_id TEXT, family TEXT, target TEXT, title TEXT, status TEXT, root_cause TEXT, evidence_id TEXT, severity TEXT, cwe TEXT, impact TEXT, reproduction_steps TEXT, affected_parameter TEXT, http_method TEXT);
            CREATE TABLE verification_runs(id TEXT PRIMARY KEY, finding_id TEXT, verdict TEXT, evidence_id TEXT, reason TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE evidence(id TEXT PRIMARY KEY, engagement_id TEXT, sha256 TEXT, relative_path TEXT, bytes INTEGER);
            INSERT INTO evidence VALUES('ev-1', 'e1', 'deadbeef', 'artifacts/ev1.txt', 42);
            INSERT INTO findings VALUES('agx-1', 'e1', 't1', 'access-auth', 'https://10.10.20.5/api/orders/1', 'IDOR on Order Endpoint', 'poc_verified', 'Missing object ownership check', 'ev-1', 'high', 'CWE-639', 'Cross-user order read', 'GET /api/orders/2', 'id', 'GET');
            INSERT INTO verification_runs(id, finding_id, verdict, evidence_id, reason) VALUES('vr-1', 'agx-1', 'poc_verified', 'ev-1', 'Canary confirmed');
            """
        )
        conn.commit()
        conn.close()
        return subprocess.CompletedProcess(cmd, 0, stdout="NIPE run complete", stderr="")

    finished = run_nipe_job(db_session, job.id, runner=fake_agntx_runner, claimed=True)
    assert finished.status == "completed"

    ingested = (
        db_session.query(SecurityFinding)
        .filter(SecurityFinding.nipe_job_id == job.id)
        .all()
    )
    assert len(ingested) == 1
    assert ingested[0].status == "pending_review"
    assert ingested[0].verification_tier == "poc_verified"
    assert ingested[0].specialist_family == "access-auth"
    assert ingested[0].asset_id == nipe_setup["asset_a"].id


def test_nipe_launch_requires_human_confirmation_and_tenant_isolation(client, nipe_setup):
    eng = nipe_setup["engagement"]
    headers_a = auth_headers(nipe_setup["user_a"])
    headers_b = auth_headers(nipe_setup["user_b"])

    # Missing human_confirmed=true must be rejected
    resp = client.post(
        f"/api/v1/pentests/engagements/{eng.id}/nipe/launch",
        json={"human_confirmed": False, "mode": "network_and_web"},
        headers=headers_a,
    )
    assert resp.status_code == 400

    # Tenant B user cannot launch on Tenant A engagement
    resp_b = client.post(
        f"/api/v1/pentests/engagements/{eng.id}/nipe/launch",
        json={"human_confirmed": True, "mode": "network_and_web"},
        headers=headers_b,
    )
    assert resp_b.status_code == 404

    # Tenant A user launches successfully
    resp_ok = client.post(
        f"/api/v1/pentests/engagements/{eng.id}/nipe/launch",
        json={"human_confirmed": True, "mode": "network_and_web"},
        headers=headers_a,
    )
    assert resp_ok.status_code == 202
    assert resp_ok.json()["status"] == "pending"
