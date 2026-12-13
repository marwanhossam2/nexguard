"""Unit tests for controlled Nmap job execution."""

import json
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.session import Base
from app.models.role import Role
from app.models.cyber_asset import CyberAsset
from app.models.scan_job import ScanJob
from app.models.scan_target import ScanTarget
from app.models.security_finding import SecurityFinding
from app.models.tenant import Tenant
from app.models.user import User
from app.services import nmap_scanner
from app.services.nmap_scanner import parse_nmap_xml, run_scan_job


NMAP_XML = """<nmaprun>
    <host>
        <address addr="192.0.2.10" addrtype="ipv4" />
        <ports>
            <port protocol="tcp" portid="443">
                <state state="open" />
                <service name="https" product="Example Server" version="1.2" />
            </port>
        </ports>
    </host>
</nmaprun>"""


def _seed_scan(
    asset_identifier: str,
    target_value: str,
    criticality: str | None = None,
    classification: str | None = None,
):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine)
    db = session_factory()

    tenant = Tenant(name="Test", slug="test")
    db.add(tenant)
    db.flush()
    role = Role(name="Analyst", tenant_id=tenant.id)
    db.add(role)
    db.flush()
    user = User(
        email="analyst@nexguard-security.com",
        username="analyst",
        hashed_password="hash",
        tenant_id=tenant.id,
        role_id=role.id,
    )
    db.add(user)
    db.flush()
    asset = CyberAsset(
        name="Authorized host asset",
        asset_type="server",
        network_identifier=asset_identifier,
        criticality=criticality,
        classification=classification,
        tenant_id=tenant.id,
    )
    db.add(asset)
    db.flush()
    target = ScanTarget(
        name="Authorized host",
        target=target_value,
        target_type="host",
        authorization_reference="ROE-001",
        tenant_id=tenant.id,
    )
    db.add(target)
    db.flush()
    job = ScanJob(
        scanner="nmap",
        status="pending",
        target_id=target.id,
        requested_by=user.id,
        authorization_reference=target.authorization_reference,
    )
    db.add(job)
    db.commit()
    return db, job, asset


def test_run_scan_job_persists_xml_and_uses_safe_command(monkeypatch):
    db, job, asset = _seed_scan("192.0.2.10", "192.0.2.10")

    monkeypatch.setattr(nmap_scanner.shutil, "which", lambda _: "nmap")
    calls = []

    def fake_runner(command, timeout):
        calls.append((command, timeout))
        return SimpleNamespace(returncode=0, stdout=NMAP_XML, stderr="")

    result = run_scan_job(db, job.id, timeout_seconds=30, runner=fake_runner)

    assert result.status == "completed"
    assert result.result_xml == NMAP_XML
    assert len(result.observations) == 1
    assert result.observations[0].host == "192.0.2.10"
    assert result.observations[0].port == 443
    assert result.observations[0].service == "https"
    assert result.observations[0].version == "1.2"
    findings = db.query(SecurityFinding).all()
    assert len(findings) == 1
    assert findings[0].finding_type == "exposure"
    assert findings[0].severity == "informational"
    assert findings[0].status == "unverified"
    assert findings[0].asset_id == asset.id
    assert findings[0].risk_level == "low"
    assert isinstance(findings[0].risk_score, int)
    assert json.loads(findings[0].risk_factors)["port"] == 443
    assert calls == [(["nmap", "-sV", "-oX", "-", "--", "192.0.2.10"], 30)]
    db.close()


def test_hostname_target_links_finding_to_registered_asset(monkeypatch):
    """Nmap reports the resolved address, so the target value is a fallback."""
    db, job, asset = _seed_scan(
        asset_identifier="backend",
        target_value="backend",
        criticality="high",
        classification="internal",
    )
    xml = """<nmaprun><host><address addr="172.18.0.4" addrtype="ipv4" />
        <ports><port protocol="tcp" portid="8000"><state state="open" />
        <service name="http" product="Uvicorn" /></port></ports></host></nmaprun>"""

    monkeypatch.setattr(nmap_scanner.shutil, "which", lambda _: "nmap")

    result = run_scan_job(
        db,
        job.id,
        timeout_seconds=30,
        runner=lambda command, timeout: SimpleNamespace(
            returncode=0, stdout=xml, stderr=""
        ),
    )

    finding = db.query(SecurityFinding).one()
    assert result.status == "completed"
    assert finding.asset_id == asset.id
    assert finding.risk_score > 0
    factors = json.loads(finding.risk_factors)
    assert factors["asset_criticality"] == "high"
    assert factors["criticality_points"] > 0
    db.close()


def test_parse_nmap_xml_ignores_hosts_without_addresses():
    assert parse_nmap_xml("<nmaprun><host /></nmaprun>") == []
