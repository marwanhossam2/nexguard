"""OpenVAS/GMP adapter tests using a fake Greenbone client."""

import json

import pytest

from app.models.cyber_asset import CyberAsset
from app.models.scan_job import ScanJob
from app.models.scan_target import ScanTarget
from app.models.security_finding import SecurityFinding
from app.services.openvas_scanner import (
    ScanExecutionError,
    parse_openvas_report,
    run_openvas_scan_job,
)
from tests.helpers import create_role, create_tenant, create_user

REPORT_XML = """<get_reports_response status="200" status_text="OK">
  <report id="report-1">
    <results>
      <result id="result-1">
        <name>Apache HTTP Server Multiple Vulnerabilities</name>
        <host>192.0.2.10<detail><name>hostname</name><value>web.example</value></detail></host>
        <port>80/tcp</port>
        <nvt oid="1.3.6.1.4.1.25623.1.0.12345">
          <name>Apache HTTP Server Multiple Vulnerabilities</name>
          <family>Web Servers</family>
          <cvss_base>7.5</cvss_base>
          <refs>
            <ref type="cve" id="CVE-2026-0001" />
            <ref type="cve" id="CVE-2026-0002" />
          </refs>
          <solution type="VendorFix">Upgrade Apache HTTP Server to 2.4.66.</solution>
          <tags>summary=The remote Apache server is affected by flaws.|impact=Remote code execution</tags>
        </nvt>
        <severity>7.5</severity>
        <threat>High</threat>
        <qod><value>80</value><type>remote_banner</type></qod>
        <description>Long vendor description of the vulnerability.</description>
      </result>
      <result id="result-2">
        <name>Host is alive</name>
        <host>192.0.2.10</host>
        <port>general/tcp</port>
        <nvt oid="1.3.6.1.4.1.25623.1.0.100315">
          <family>General</family>
        </nvt>
        <severity>0.0</severity>
        <threat>Log</threat>
        <qod><value>98</value></qod>
        <description>Host responded to the alive test.</description>
      </result>
    </results>
  </report>
</get_reports_response>"""


def _seed_job(db_session, *, target_value="192.0.2.10", asset_identifier=None):
    tenant = create_tenant(db_session, "OpenVAS Tenant", "openvas-tenant")
    role = create_role(db_session, tenant, "Analyst")
    user = create_user(db_session, tenant, role, "openvas-user")
    asset = CyberAsset(
        name="Web server",
        asset_type="server",
        network_identifier=asset_identifier or target_value,
        criticality="high",
        classification="internal",
        tenant_id=tenant.id,
    )
    db_session.add(asset)
    db_session.flush()
    target = ScanTarget(
        name="Authorized web server",
        target=target_value,
        target_type="host",
        authorization_reference="ROE-OV-001",
        tenant_id=tenant.id,
    )
    db_session.add(target)
    db_session.flush()
    job = ScanJob(
        scanner="openvas",
        status="running",
        target_id=target.id,
        requested_by=user.id,
        authorization_reference=target.authorization_reference,
    )
    db_session.add(job)
    db_session.commit()
    return job, asset


class FakeOpenVASClient:
    def __init__(self, states=None):
        self.states = list(states or [])
        self.report_xml = REPORT_XML
        self.target_request = None
        self.task_request = None
        self.started = None
        self.stopped = None
        self.deleted_tasks = []
        self.deleted_targets = []
        self.closed = False

    def create_target(self, name, hosts, *, comment=None, port_list_id=None):
        self.target_request = {
            "name": name,
            "hosts": hosts,
            "comment": comment,
            "port_list_id": port_list_id,
        }
        return "target-uuid"

    def create_task(self, name, target_id, *, comment=None):
        self.task_request = {
            "name": name,
            "target_id": target_id,
            "comment": comment,
        }
        return "task-uuid"

    def start_task(self, task_id):
        self.started = task_id

    def get_task_state(self, task_id):
        if self.states:
            return self.states.pop(0)
        return "Done", "report-1"

    def get_report_xml(self, report_id):
        return self.report_xml

    def stop_task(self, task_id):
        self.stopped = task_id

    def delete_task(self, task_id):
        self.deleted_tasks.append(task_id)

    def delete_target(self, target_id):
        self.deleted_targets.append(target_id)

    def close(self):
        self.closed = True


class StuckOpenVASClient(FakeOpenVASClient):
    def get_task_state(self, task_id):
        return "Running", None


def test_parse_openvas_report_normalizes_results():
    results = parse_openvas_report(REPORT_XML)

    assert len(results) == 2
    high = results[0]
    assert high["host"] == "192.0.2.10"
    assert high["port"] == 80
    assert high["protocol"] == "tcp"
    assert high["severity"] == pytest.approx(7.5)
    assert high["threat"] == "High"
    assert high["cves"] == ["CVE-2026-0001", "CVE-2026-0002"]
    assert high["solution"].startswith("Upgrade Apache")
    assert high["family"] == "Web Servers"
    assert high["qod"] == 80
    assert high["oid"] == "1.3.6.1.4.1.25623.1.0.12345"


def test_run_openvas_job_imports_vulnerability_findings(db_session):
    job, asset = _seed_job(db_session)
    client = FakeOpenVASClient(states=[("Running", None), ("Done", "report-1")])

    result = run_openvas_scan_job(
        db_session,
        job.id,
        timeout_seconds=60,
        poll_interval_seconds=0,
        client_factory=lambda: client,
        sleep=lambda _: None,
        clock=lambda: 0.0,
        claimed=True,
    )

    assert result.status == "completed"
    assert result.phase == "Completed (1 findings)"
    assert result.external_task_id == "task-uuid"
    assert result.external_report_id == "report-1"
    assert client.started == "task-uuid"
    assert client.target_request["hosts"] == ["192.0.2.10"]
    assert client.target_request["comment"].endswith("ROE-OV-001")
    assert client.task_request["target_id"] == "target-uuid"
    assert client.closed is True

    findings = db_session.query(SecurityFinding).all()
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_type == "vulnerability"
    assert finding.source == "openvas"
    assert finding.severity == "high"
    assert finding.status == "unverified"
    assert finding.confidence == "high"
    assert finding.cvss_score == pytest.approx(7.5)
    assert finding.risk_score == 75
    assert finding.risk_level == "high"
    assert finding.asset_id == asset.id
    assert finding.scan_job_id == job.id
    assert finding.observation_id is None
    assert "CVE-2026-0001" in finding.cve
    assert "CVE-2026-0002" in finding.cve
    assert "Upgrade Apache" in finding.description

    factors = json.loads(finding.risk_factors)
    assert factors["model"] == "cvss"
    assert factors["cvss_score"] == pytest.approx(7.5)
    assert factors["solution_available"] is True


def test_openvas_timeout_stops_remote_task(db_session):
    job, _ = _seed_job(db_session)
    client = StuckOpenVASClient()
    elapsed = {"value": 0.0}

    def clock():
        elapsed["value"] += 1000.0
        return elapsed["value"]

    result = run_openvas_scan_job(
        db_session,
        job.id,
        timeout_seconds=3600,
        poll_interval_seconds=0,
        client_factory=lambda: client,
        sleep=lambda _: None,
        clock=clock,
        claimed=True,
    )

    assert result.status == "failed"
    assert "exceeded 3600 seconds" in result.error_message
    assert client.stopped == "task-uuid"
    assert client.closed is True


def test_openvas_connection_error_marks_job_failed(db_session):
    job, _ = _seed_job(db_session)

    def failing_factory():
        raise ScanExecutionError("OpenVAS GMP socket not found")

    result = run_openvas_scan_job(
        db_session,
        job.id,
        timeout_seconds=60,
        poll_interval_seconds=0,
        client_factory=failing_factory,
        sleep=lambda _: None,
        clock=lambda: 0.0,
        claimed=True,
    )

    assert result.status == "failed"
    assert "socket not found" in result.error_message
    assert db_session.query(SecurityFinding).count() == 0


def test_openvas_skips_log_threat_results(db_session):
    job, _ = _seed_job(db_session)
    client = FakeOpenVASClient()

    result = run_openvas_scan_job(
        db_session,
        job.id,
        timeout_seconds=60,
        poll_interval_seconds=0,
        client_factory=lambda: client,
        sleep=lambda _: None,
        clock=lambda: 0.0,
        claimed=True,
    )

    assert result.status == "completed"
    assert db_session.query(SecurityFinding).count() == 1
