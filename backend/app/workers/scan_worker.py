"""Run pending authorized scan jobs from the command line."""

import argparse
import shutil
import subprocess
import sys
import time

from app.core.config import settings
from app.db.session import SessionLocal
from app.services.nmap_scanner import (
    ScanExecutionError,
    claim_next_job,
    recover_stale_jobs,
    run_scan_job,
)
from app.services.openvas_scanner import run_openvas_scan_job


def run_once(
    job_id: int | None = None,
    scanners: list[str] | None = None,
) -> bool:
    db = SessionLocal()
    try:
        job = claim_next_job(db, job_id=job_id, scanners=scanners)
        if job is None:
            return False

        try:
            if job.scanner == "openvas":
                result = run_openvas_scan_job(
                    db,
                    job.id,
                    timeout_seconds=settings.OPENVAS_TIMEOUT_SECONDS,
                    poll_interval_seconds=settings.OPENVAS_POLL_INTERVAL_SECONDS,
                    claimed=True,
                )
            else:
                result = run_scan_job(
                    db,
                    job.id,
                    timeout_seconds=settings.SCAN_TIMEOUT_SECONDS,
                    claimed=True,
                )
            print(f"Scan job {result.id} finished with status: {result.status}")
        except ScanExecutionError as exc:
            job.status = "failed"
            job.progress = 100
            job.phase = "Scan failed"
            job.error_message = str(exc)[-4000:]
            db.commit()
            print(f"Scan job {job.id} could not start: {exc}")
        return True
    finally:
        db.close()


def recover_and_report() -> None:
    db = SessionLocal()
    try:
        recovered = recover_stale_jobs(db, settings.SCAN_STALE_MINUTES)
        if recovered:
            print(f"Recovered {recovered} stale scan job(s).")
    finally:
        db.close()


def check_environment() -> int:
    """Verify that the Nmap executable is available before starting work."""
    path = shutil.which("nmap")
    if path is None:
        print(
            "Nmap was not found on PATH. Install Nmap in the worker image or "
            "install it locally before running scans.",
            file=sys.stderr,
        )
        return 1

    try:
        result = subprocess.run(
            ["nmap", "--version"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"Unable to execute Nmap at {path}: {exc}", file=sys.stderr)
        return 1

    if result.returncode != 0:
        print(
            f"Nmap at {path} returned exit code {result.returncode}: "
            f"{(result.stderr or '').strip()}",
            file=sys.stderr,
        )
        return 1

    version_line = (result.stdout or result.stderr).strip().splitlines()
    print(f"Nmap found at {path}: {version_line[0] if version_line else 'unknown version'}")
    return 0


def check_openvas_environment() -> int:
    """Verify that gvmd is reachable and the GMP credentials work."""
    from app.services.openvas_scanner import GmpOpenVASClient

    client = None
    try:
        client = GmpOpenVASClient()
    except Exception as exc:
        print(f"OpenVAS check failed: {exc}", file=sys.stderr)
        return 1
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

    print("OpenVAS GMP connection and authentication succeeded.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job-id", type=int, help="Run a specific pending job")
    parser.add_argument("--once", action="store_true", help="Process at most one pending job")
    parser.add_argument("--interval", type=int, default=10, help="Polling interval in seconds")
    parser.add_argument(
        "--scanner",
        action="append",
        choices=["nmap", "openvas"],
        help="Only process jobs for this scanner (repeatable)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify that the scanner is available and exit",
    )
    args = parser.parse_args()

    if args.check:
        if args.scanner and "openvas" in args.scanner:
            return check_openvas_environment()
        return check_environment()

    recover_and_report()

    if args.once or args.job_id is not None:
        run_once(args.job_id, scanners=args.scanner)
        return 0

    while True:
        if not run_once(scanners=args.scanner):
            time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main())
