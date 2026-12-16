"""Isolated worker executing scope-fenced AgntX-Hunter NIPE jobs."""

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Callable, Optional, Sequence

from sqlalchemy.orm import Session

from app.audit.service import record_audit
from app.core.config import settings
from app.db.session import SessionLocal
from app.models.nipe_job import NipeJob
from app.models.scan_job import ScanJob
from app.models.scan_observation import ScanObservation
from app.models.scan_target import ScanTarget
from app.models.security_finding import SecurityFinding
from app.services.nipe_ingestor import ResultIngestor
from app.services.nipe_scope import HunterLeadSeeder

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


def _default_runner(
    command: Sequence[str],
    *,
    cwd: str,
    env: dict[str, str],
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        shell=False,
    )


def recover_stale_nipe_jobs(db: Session, older_than_minutes: int = 60) -> int:
    """Fail NIPE jobs orphaned by a crashed worker."""
    if older_than_minutes <= 0:
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(minutes=older_than_minutes)
    count = (
        db.query(NipeJob)
        .filter(
            NipeJob.status == "running",
            NipeJob.started_at.isnot(None),
            NipeJob.started_at < cutoff,
        )
        .update(
            {
                NipeJob.status: "failed",
                NipeJob.progress: 100,
                NipeJob.current_phase: "Interrupted (stale recovery)",
                NipeJob.error_message: "Worker stopped before NIPE job completed.",
                NipeJob.completed_at: datetime.now(timezone.utc),
            },
            synchronize_session=False,
        )
    )
    db.commit()
    return count


def claim_next_nipe_job(db: Session, job_id: Optional[int] = None) -> Optional[NipeJob]:
    """Atomically claim one pending NipeJob using FOR UPDATE SKIP LOCKED on PostgreSQL."""
    query = db.query(NipeJob).filter(NipeJob.status == "pending")
    if job_id is not None:
        query = query.filter(NipeJob.id == job_id)
    if db.get_bind() is not None and db.get_bind().dialect.name == "postgresql":
        query = query.with_for_update(skip_locked=True)

    job = query.order_by(NipeJob.created_at).first()
    if job is None:
        return None

    now = datetime.now(timezone.utc)
    job.status = "running"
    job.progress = 10
    job.current_phase = "Preparing isolated NIPE workspace"
    job.started_at = now
    job.heartbeat_at = now
    db.commit()
    db.refresh(job)
    return job


def _prepare_workspace(db: Session, job: NipeJob) -> tuple[Path, Path, Path, Path]:
    base = Path(settings.NIPE_WORKSPACES_DIR)
    ws = base / str(job.tenant_id) / str(job.engagement_id) / str(job.id)
    artifacts_dir = ws / "artifacts"
    output_dir = ws / "output"
    ws.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    output_dir.mkdir(parents=True, exist_ok=True)

    scope_path = ws / "scope.json"
    scope_path.write_text(json.dumps(job.scope_json, indent=2), encoding="utf-8")

    # Seed hunter-lead candidates from tenant's latest open Nmap observations
    obs_rows = (
        db.query(ScanObservation)
        .join(ScanJob, ScanObservation.job_id == ScanJob.id)
        .join(ScanTarget, ScanJob.target_id == ScanTarget.id)
        .filter(
            ScanTarget.tenant_id == job.tenant_id,
            ScanObservation.state == "open",
        )
        .order_by(ScanObservation.id.desc())
        .limit(200)
        .all()
    )
    obs_ids = [o.id for o in obs_rows]
    findings_by_obs = {}
    if obs_ids:
        for f in (
            db.query(SecurityFinding)
            .filter(
                SecurityFinding.tenant_id == job.tenant_id,
                SecurityFinding.observation_id.in_(obs_ids),
            )
            .all()
        ):
            if f.observation_id is not None:
                findings_by_obs[f.observation_id] = f

    leads = HunterLeadSeeder().build_leads(obs_rows, findings_by_obs)
    (ws / "leads.json").write_text(json.dumps(leads, indent=2), encoding="utf-8")

    db_path = ws / "framework-v4.db"
    job.workspace_path = str(ws)
    db.commit()
    return ws, scope_path, db_path, output_dir


def run_nipe_job(
    db: Session,
    job_id: int,
    *,
    timeout_seconds: Optional[int] = None,
    runner: CommandRunner = _default_runner,
    claimed: bool = False,
) -> NipeJob:
    job = db.query(NipeJob).filter(NipeJob.id == job_id).first()
    if job is None:
        raise ValueError("NipeJob not found")
    expected = "running" if claimed else "pending"
    if job.status != expected:
        raise ValueError(f"NipeJob is not {expected}: {job.status}")

    if job.abort_requested:
        job.status = "aborted"
        job.current_phase = "Aborted before execution"
        job.completed_at = datetime.now(timezone.utc)
        db.commit()
        return job

    timeout = timeout_seconds or settings.NIPE_TIMEOUT_SECONDS
    ws, scope_path, db_path, output_dir = _prepare_workspace(db, job)
    agntx_eid = next(iter((job.scope_json or {}).get("engagements", {}).keys()), f"ng-{job.tenant_id}-{job.engagement_id}")

    job.progress = 30
    job.current_phase = "Running AgntX-Hunter specialists"
    job.heartbeat_at = datetime.now(timezone.utc)
    db.commit()

    cmd = [
        sys.executable,
        "-B",
        "-m",
        "pentest.framework.cli",
        "--scope",
        str(scope_path),
        "--db",
        str(db_path),
        "--engagement",
        agntx_eid,
        "--output",
        str(output_dir),
        "--artifacts-dir",
        str(ws / "artifacts"),
        "run",
        "--live",
    ]
    env = {
        **os.environ,
        "AGNTX_MAX_PARALLEL": str(settings.NIPE_MAX_PARALLEL),
        "AGNTX_LEADS_PATH": str(ws / "leads.json"),
    }

    try:
        completed = runner(cmd, cwd=settings.AGNTX_HUNTER_DIR, env=env, timeout=timeout)
        job.logs_tail = ((completed.stdout or "") + "\n" + (completed.stderr or ""))[-8000:]
        if completed.returncode not in (0, 2):
            job.status = "failed"
            job.progress = 100
            job.current_phase = "AgntX-Hunter execution failed"
            job.error_message = (completed.stderr or "Non-zero AgntX CLI exit code")[-4000:]
        else:
            job.progress = 85
            job.current_phase = "Ingesting verified findings"
            db.commit()
            summary = ResultIngestor().ingest(db, job, db_path)
            job.status = "completed"
            job.progress = 100
            job.current_phase = f"Completed ({summary.total} findings synced)"
            job.error_message = None
    except subprocess.TimeoutExpired:
        job.status = "failed"
        job.progress = 100
        job.current_phase = "NIPE execution timed out"
        job.error_message = f"Timed out after {timeout}s"
    except Exception as exc:
        job.status = "failed"
        job.progress = 100
        job.current_phase = "NIPE execution error"
        job.error_message = str(exc)[-4000:]

    job.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(job)
    record_audit(
        action="nipe_job_finished",
        resource="nipe_job",
        resource_id=job.id,
        user_id=job.requested_by,
        tenant_id=job.tenant_id,
        details={"status": job.status, "phase": job.current_phase},
        db=db,
    )
    return job


def check_environment() -> int:
    agntx_dir = Path(settings.AGNTX_HUNTER_DIR)
    cli_file = agntx_dir / "pentest" / "framework" / "cli.py"
    if not cli_file.exists():
        print(f"AgntX-Hunter CLI not found at {cli_file}", file=sys.stderr)
        return 1
    print(f"AgntX-Hunter CLI ready at {cli_file}")
    return 0


def run_once(job_id: Optional[int] = None) -> bool:
    db = SessionLocal()
    try:
        job = claim_next_nipe_job(db, job_id=job_id)
        if job is None:
            return False
        run_nipe_job(db, job.id, claimed=True)
        return True
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job-id", type=int, help="Run a specific pending NIPE job")
    parser.add_argument("--once", action="store_true", help="Process at most one pending job")
    parser.add_argument("--interval", type=int, default=10, help="Polling interval in seconds")
    parser.add_argument("--check", action="store_true", help="Verify AgntX-Hunter runtime")
    args = parser.parse_args()

    if args.check:
        return check_environment()

    db = SessionLocal()
    try:
        recover_stale_nipe_jobs(db, settings.NIPE_STALE_MINUTES)
    finally:
        db.close()

    if args.once or args.job_id is not None:
        run_once(args.job_id)
        return 0

    while True:
        if not run_once():
            time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
