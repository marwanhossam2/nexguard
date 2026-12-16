"""Controlled Nmap execution for authorized, registered scan jobs."""

from datetime import datetime, timedelta, timezone
import shutil
import subprocess
from typing import Callable, Sequence
from xml.etree import ElementTree

from sqlalchemy.orm import Session

from app.models.scan_job import ScanJob
from app.models.scan_observation import ScanObservation
from app.services.finding_ingestion import generate_exposure_findings
from app.services.scan_common import ScanExecutionError, validate_scan_target

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


def _validate_target(target: str) -> None:
    validate_scan_target(target)


def _default_runner(command: Sequence[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def parse_nmap_xml(result_xml: str) -> list[dict[str, object | None]]:
    """Normalize supported Nmap host, port, and service fields."""
    root = ElementTree.fromstring(result_xml)
    observations: list[dict[str, object | None]] = []

    for host_node in root.findall("host"):
        address_node = host_node.find("address")
        hostname_node = host_node.find("hostnames/hostname")
        host = (
            address_node.get("addr") if address_node is not None else None
        ) or (hostname_node.get("name") if hostname_node is not None else None)
        if not host:
            continue

        ports = host_node.findall("ports/port")
        if not ports:
            observations.append(
                {
                    "host": host,
                    "port": None,
                    "protocol": None,
                    "state": None,
                    "service": None,
                    "product": None,
                    "version": None,
                    "cpe": None,
                }
            )
            continue

        for port_node in ports:
            state_node = port_node.find("state")
            service_node = port_node.find("service")
            cpe_node = service_node.find("cpe") if service_node is not None else None
            observations.append(
                {
                    "host": host,
                    "port": int(port_node.get("portid")) if port_node.get("portid") else None,
                    "protocol": port_node.get("protocol"),
                    "state": state_node.get("state") if state_node is not None else None,
                    "service": service_node.get("name") if service_node is not None else None,
                    "product": service_node.get("product") if service_node is not None else None,
                    "version": service_node.get("version") if service_node is not None else None,
                    "cpe": (cpe_node.text.strip() if cpe_node is not None and cpe_node.text else None),
                }
            )
    return observations


def claim_next_job(
    db: Session,
    job_id: int | None = None,
    scanners: Sequence[str] | None = None,
) -> ScanJob | None:
    """Atomically move the next pending job to ``running``.

    ``scanners`` lets a worker serve only one engine (for example OpenVAS
    jobs run for a long time and must not block Nmap discovery).

    PostgreSQL uses ``FOR UPDATE SKIP LOCKED`` so multiple workers never claim
    the same job. Other databases fall back to a normal row lock.
    """
    query = db.query(ScanJob).filter(ScanJob.status == "pending")
    if job_id is not None:
        query = query.filter(ScanJob.id == job_id)
    if scanners:
        query = query.filter(ScanJob.scanner.in_(list(scanners)))

    if db.get_bind() is not None and db.get_bind().dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)

    job = query.order_by(ScanJob.created_at).first()
    if job is None:
        return None

    job.status = "running"
    job.progress = 15
    job.phase = "Claiming scan job"
    job.started_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)
    return job


def recover_stale_jobs(db: Session, older_than_minutes: int = 30) -> int:
    """Fail jobs that were left running by a crashed worker."""
    if older_than_minutes <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=older_than_minutes)
    count = (
        db.query(ScanJob)
        .filter(
            ScanJob.status == "running",
            ScanJob.started_at.isnot(None),
            ScanJob.started_at < cutoff,
        )
        .update(
            {
                ScanJob.status: "failed",
                ScanJob.progress: 100,
                ScanJob.phase: "Scan interrupted",
                ScanJob.error_message: (
                    "The worker stopped before this scan completed. "
                    "The job was marked failed during recovery."
                ),
                ScanJob.completed_at: datetime.now(timezone.utc),
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return count


def run_scan_job(
    db: Session,
    job_id: int,
    timeout_seconds: int = 300,
    runner: CommandRunner = _default_runner,
    claimed: bool = False,
) -> ScanJob:
    """Execute one pending (or already claimed) Nmap job and persist results."""
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if job is None:
        raise ScanExecutionError("Scan job not found")

    expected_status = "running" if claimed else "pending"
    if job.status != expected_status:
        raise ScanExecutionError(f"Scan job is not {expected_status}: {job.status}")
    if job.target_record is None or not job.target_record.is_active:
        raise ScanExecutionError("Scan target is missing or inactive")

    target = job.target_record.target
    _validate_target(target)
    if job.scanner != "nmap":
        raise ScanExecutionError(f"Unsupported scanner: {job.scanner}")
    if shutil.which("nmap") is None:
        raise ScanExecutionError("Nmap executable is not installed")

    job.status = "running"
    job.progress = 35
    job.phase = "Nmap discovery in progress"
    if job.started_at is None:
        job.started_at = datetime.now(timezone.utc)
    db.commit()

    command = ["nmap", "-sV", "-oX", "-", "--", target]
    try:
        completed = runner(command, timeout_seconds)
        if completed.returncode != 0:
            job.status = "failed"
            job.progress = 100
            job.phase = "Scan failed"
            job.error_message = (completed.stderr or "Nmap returned a non-zero exit code")[-4000:]
        else:
            job.progress = 80
            job.phase = "Normalizing Nmap results"
            job.result_xml = completed.stdout
            for observation in parse_nmap_xml(completed.stdout):
                db.add(ScanObservation(job_id=job.id, **observation))
            db.flush()
            generate_exposure_findings(db, job.id)
            job.status = "completed"
            job.progress = 100
            job.phase = "Completed"
            job.error_message = None
    except ElementTree.ParseError as exc:
        job.status = "failed"
        job.progress = 100
        job.phase = "Scan failed"
        job.error_message = f"Invalid Nmap XML: {exc}"
    except subprocess.TimeoutExpired:
        job.status = "failed"
        job.progress = 100
        job.phase = "Scan failed"
        job.error_message = f"Nmap timed out after {timeout_seconds} seconds"
    except OSError as exc:
        job.status = "failed"
        job.progress = 100
        job.phase = "Scan failed"
        job.error_message = str(exc)[-4000:]
    except Exception as exc:  # Keep unexpected failures visible on the job record.
        job.status = "failed"
        job.progress = 100
        job.phase = "Scan failed"
        job.error_message = str(exc)[-4000:]

    job.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)
    return job
