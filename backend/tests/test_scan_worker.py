"""Scan worker claim and recovery tests."""

from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from app.models.scan_job import ScanJob
from app.models.scan_target import ScanTarget
from app.services import nmap_scanner
from app.services.nmap_scanner import claim_next_job, recover_stale_jobs, run_scan_job
from app.workers import scan_worker
from tests.helpers import create_role, create_tenant, create_user

NMAP_XML = """<nmaprun>
    <host>
        <address addr="192.0.2.10" addrtype="ipv4" />
        <ports>
            <port protocol="tcp" portid="22">
                <state state="open" />
                <service name="ssh" product="OpenSSH" version="9.0" />
            </port>
        </ports>
    </host>
</nmaprun>"""


def _pending_job(db_session, status="pending"):
    tenant = create_tenant(db_session, "Worker Tenant", "worker-tenant")
    role = create_role(db_session, tenant, "Analyst")
    user = create_user(db_session, tenant, role, "worker-user")
    target = ScanTarget(
        name="Worker target",
        target="192.0.2.10",
        authorization_reference="ROE-W",
        tenant_id=tenant.id,
    )
    db_session.add(target)
    db_session.flush()
    job = ScanJob(
        scanner="nmap",
        status=status,
        target_id=target.id,
        requested_by=user.id,
        authorization_reference="ROE-W",
    )
    db_session.add(job)
    db_session.commit()
    return job


def test_claim_next_job_marks_job_running(db_session):
    job = _pending_job(db_session)

    claimed = claim_next_job(db_session)
    assert claimed is not None
    assert claimed.id == job.id
    assert claimed.status == "running"
    assert claimed.started_at is not None

    assert claim_next_job(db_session) is None


def test_claim_next_job_filters_by_scanner(db_session):
    nmap_job = _pending_job(db_session)
    openvas_job = ScanJob(
        scanner="openvas",
        status="pending",
        target_id=nmap_job.target_id,
        requested_by=nmap_job.requested_by,
        authorization_reference="ROE-W",
    )
    db_session.add(openvas_job)
    db_session.commit()

    claimed_openvas = claim_next_job(db_session, scanners=["openvas"])
    assert claimed_openvas is not None
    assert claimed_openvas.id == openvas_job.id
    assert claim_next_job(db_session, scanners=["openvas"]) is None

    claimed_nmap = claim_next_job(db_session, scanners=["nmap"])
    assert claimed_nmap is not None
    assert claimed_nmap.id == nmap_job.id


def test_claimed_job_can_be_executed(db_session, monkeypatch):
    job = _pending_job(db_session)
    claim_next_job(db_session)

    monkeypatch.setattr(nmap_scanner.shutil, "which", lambda _: "nmap")

    def fake_runner(command, timeout):
        return SimpleNamespace(returncode=0, stdout=NMAP_XML, stderr="")

    result = run_scan_job(
        db_session, job.id, timeout_seconds=30, runner=fake_runner, claimed=True
    )
    assert result.status == "completed"
    assert len(result.observations) == 1
    assert result.observations[0].service == "ssh"


def test_recover_stale_running_jobs(db_session):
    job = _pending_job(db_session, status="running")
    job.started_at = datetime.now(timezone.utc) - timedelta(hours=2)
    db_session.commit()

    assert recover_stale_jobs(db_session, older_than_minutes=30) == 1

    db_session.refresh(job)
    assert job.status == "failed"
    assert job.progress == 100
    assert job.phase == "Scan interrupted"


def test_check_environment_reports_missing_nmap(monkeypatch, capsys):
    monkeypatch.setattr(scan_worker.shutil, "which", lambda _: None)

    assert scan_worker.check_environment() == 1
    assert "not found on PATH" in capsys.readouterr().err


def test_check_environment_reports_nmap_version(monkeypatch, capsys):
    monkeypatch.setattr(scan_worker.shutil, "which", lambda _: "C:/nmap/nmap.exe")
    monkeypatch.setattr(
        scan_worker.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="Nmap version 7.95 ( https://nmap.org )\n", stderr=""
        ),
    )

    assert scan_worker.check_environment() == 0
    assert "Nmap version 7.95" in capsys.readouterr().out
