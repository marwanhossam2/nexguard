"""Authorized OpenVAS/Greenbone vulnerability scans over GMP.

NexGuard never runs OpenVAS implicitly. A scan job can only be created for a
registered target that carries an authorization reference, and the worker that
executes it is started explicitly (see the ``openvas`` Compose profile).

The adapter talks to ``gvmd`` through the Greenbone Management Protocol. It
creates a temporary target and task, waits for completion, imports the results
as *vulnerability* findings with CVSS/CVE data, and leaves the remote objects in
place for audit purposes by default.
"""

from __future__ import annotations

import json
import time
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Protocol
from xml.etree import ElementTree

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.scan_job import ScanJob
from app.models.security_finding import SecurityFinding
from app.services.finding_ingestion import resolve_asset_for_identifiers
from app.services.scan_common import ScanExecutionError, validate_scan_target

SUCCESSFUL_TASK_STATES = {"Done"}
FAILED_TASK_STATES = {"Stopped", "Interrupted", "Error", "Failed"}
LOG_THREAT = "log"
MAX_DESCRIPTION_LENGTH = 8000


class OpenVASClient(Protocol):
    """Minimal GMP surface used by the scanner (fakeable in tests)."""

    def create_target(
        self,
        name: str,
        hosts: list[str],
        *,
        comment: str | None = None,
        port_list_id: str | None = None,
    ) -> str: ...

    def create_task(
        self,
        name: str,
        target_id: str,
        *,
        comment: str | None = None,
    ) -> str: ...

    def start_task(self, task_id: str) -> None: ...

    def get_task_state(self, task_id: str) -> tuple[str, str | None]: ...

    def get_report_xml(self, report_id: str) -> str: ...

    def stop_task(self, task_id: str) -> None: ...

    def delete_task(self, task_id: str) -> None: ...

    def delete_target(self, target_id: str) -> None: ...

    def close(self) -> None: ...


class GmpOpenVASClient:
    """Real GMP client backed by ``python-gvm``."""

    def __init__(self) -> None:
        self._stack: ExitStack | None = ExitStack()
        try:
            self._gmp = self._connect()
        except Exception as exc:  # pragma: no cover - exercised by integration use
            self.close()
            raise ScanExecutionError(f"Unable to connect to OpenVAS: {exc}") from exc

    def _connect(self):
        # Imported lazily so the API and Nmap worker keep working when the
        # optional dependency or the OpenVAS profile is not available.
        from gvm.connections import TLSConnection, UnixSocketConnection
        from gvm.protocols.gmp import Gmp

        if settings.OPENVAS_GMP_HOST:
            connection = TLSConnection(
                hostname=settings.OPENVAS_GMP_HOST,
                port=settings.OPENVAS_GMP_PORT,
            )
        else:
            socket_path = Path(settings.OPENVAS_GMP_SOCKET)
            if not socket_path.exists():
                raise ScanExecutionError(
                    "OpenVAS GMP socket not found at "
                    f"{socket_path}. Start the Greenbone services with "
                    "`docker compose --profile openvas up -d`."
                )
            connection = UnixSocketConnection(path=str(socket_path))

        assert self._stack is not None
        gmp = self._stack.enter_context(Gmp(connection=connection))
        try:
            gmp.authenticate(settings.OPENVAS_USERNAME, settings.OPENVAS_PASSWORD)
        except Exception as exc:
            raise ScanExecutionError(
                "OpenVAS authentication failed. Check OPENVAS_USERNAME and "
                f"OPENVAS_PASSWORD: {exc}"
            ) from exc
        return gmp

    @staticmethod
    def _response_id(response: str, command: str) -> str:
        try:
            root = ElementTree.fromstring(response)
        except ElementTree.ParseError as exc:
            raise ScanExecutionError(
                f"OpenVAS returned invalid XML for {command}: {exc}"
            ) from exc
        identifier = root.get("id")
        if not identifier:
            status_text = root.get("status_text") or response[:200]
            raise ScanExecutionError(f"OpenVAS rejected {command}: {status_text}")
        return identifier

    def create_target(
        self,
        name: str,
        hosts: list[str],
        *,
        comment: str | None = None,
        port_list_id: str | None = None,
    ) -> str:
        response = self._gmp.create_target(
            name,
            hosts=hosts,
            comment=comment,
            port_list_id=port_list_id or settings.OPENVAS_PORT_LIST_ID,
        )
        return self._response_id(response, "create_target")

    def create_task(
        self,
        name: str,
        target_id: str,
        *,
        comment: str | None = None,
    ) -> str:
        response = self._gmp.create_task(
            name,
            config_id=settings.OPENVAS_SCAN_CONFIG_ID,
            target_id=target_id,
            scanner_id=settings.OPENVAS_SCANNER_ID,
            comment=comment,
        )
        return self._response_id(response, "create_task")

    def start_task(self, task_id: str) -> None:
        response = self._gmp.start_task(task_id)
        root = ElementTree.fromstring(response)
        status = root.get("status")
        if status is not None and status != "200":
            raise ScanExecutionError(
                f"OpenVAS could not start the task: {root.get('status_text') or status}"
            )

    def get_task_state(self, task_id: str) -> tuple[str, str | None]:
        response = self._gmp.get_task(task_id)
        root = ElementTree.fromstring(response)
        task = root.find("task")
        if task is None:
            raise ScanExecutionError("OpenVAS returned no task for the scan")
        state = (task.findtext("status") or "").strip() or "Unknown"
        report_node = task.find("last_report/report")
        report_id = report_node.get("id") if report_node is not None else None
        if not report_id:
            report_node = task.find("report/report")
            report_id = report_node.get("id") if report_node is not None else None
        return state, report_id

    def get_report_xml(self, report_id: str) -> str:
        return self._gmp.get_report(
            report_id, details=True, ignore_pagination=True
        )

    def stop_task(self, task_id: str) -> None:
        self._gmp.stop_task(task_id)

    def delete_task(self, task_id: str) -> None:
        self._gmp.delete_task(task_id, ultimate=True)

    def delete_target(self, target_id: str) -> None:
        self._gmp.delete_target(target_id, ultimate=True)

    def close(self) -> None:
        if self._stack is not None:
            try:
                self._stack.close()
            finally:
                self._stack = None


def _default_client_factory() -> OpenVASClient:
    return GmpOpenVASClient()


def _text(element: ElementTree.Element | None, path: str) -> str | None:
    if element is None:
        return None
    node = element.find(path)
    if node is None:
        return None
    value = (node.text or "").strip()
    return value or None


def _parse_tags(raw: str | None) -> dict[str, str]:
    tags: dict[str, str] = {}
    for part in (raw or "").split("|"):
        if "=" in part:
            key, value = part.split("=", 1)
            tags[key.strip().lower()] = value.strip()
    return tags


def _parse_port(raw: str | None) -> tuple[int | None, str | None]:
    if not raw:
        return None, None
    if "/" in raw:
        number, protocol = raw.split("/", 1)
        return (int(number) if number.isdigit() else None), protocol or None
    if raw.isdigit():
        return int(raw), None
    return None, raw


def severity_for_cvss(score: float) -> str:
    """Map a CVSS base score to the shared severity vocabulary."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "informational"


def parse_openvas_report(report_xml: str) -> list[dict[str, Any]]:
    """Normalize GMP report results into plain dictionaries."""
    try:
        root = ElementTree.fromstring(report_xml)
    except ElementTree.ParseError as exc:
        raise ScanExecutionError(f"OpenVAS returned an invalid report: {exc}") from exc

    results: list[dict[str, Any]] = []
    for result in root.iter("result"):
        host_node = result.find("host")
        host = (host_node.text or "").strip() if host_node is not None else ""
        if not host:
            host = _text(result, "host/ip") or ""
        if not host:
            continue

        nvt = result.find("nvt")
        tags = _parse_tags(_text(nvt, "tags"))
        try:
            severity = float(_text(result, "severity") or "0")
        except ValueError:
            severity = 0.0
        severity = max(0.0, min(10.0, severity))

        try:
            qod = int(float(_text(result, "qod/value") or "0"))
        except ValueError:
            qod = 0

        port, protocol = _parse_port(_text(result, "port"))
        cves = sorted(
            {
                ref.get("id", "").strip().upper()
                for ref in (nvt.findall("refs/ref") if nvt is not None else [])
                if (ref.get("type") or "").lower() == "cve" and ref.get("id")
            }
        )
        description = _text(result, "description") or tags.get("summary") or ""
        results.append(
            {
                "oid": nvt.get("oid") if nvt is not None else None,
                "name": _text(result, "name") or "Unnamed OpenVAS result",
                "host": host,
                "port": port,
                "protocol": protocol,
                "severity": severity,
                "threat": _text(result, "threat") or "",
                "family": _text(nvt, "family"),
                "cves": cves,
                "solution": _text(nvt, "solution") or tags.get("solution") or "",
                "summary": tags.get("summary") or "",
                "description": description[:MAX_DESCRIPTION_LENGTH],
                "qod": qod,
            }
        )
    return results


def _confidence_for_qod(qod: int) -> str:
    if qod >= 70:
        return "high"
    if qod >= 30:
        return "medium"
    return "low"


def _persist_openvas_findings(
    db: Session,
    job: ScanJob,
    results: list[dict[str, Any]],
) -> int:
    tenant_id = job.target_record.tenant_id
    target_value = job.target_record.target
    asset_cache: dict[str, Any] = {}
    seen: set[tuple[str | None, str, int | None]] = set()
    created = 0

    for result in results:
        if (result["threat"] or "").lower() == LOG_THREAT and result["severity"] <= 0:
            continue
        key = (result["oid"], result["host"], result["port"])
        if key in seen:
            continue
        seen.add(key)

        asset = resolve_asset_for_identifiers(
            db, tenant_id, (result["host"], target_value), asset_cache
        )
        severity = severity_for_cvss(result["severity"])
        cves = ", ".join(result["cves"])
        title = f"{result['name']} on {result['host']}"[:255]
        factors = {
            "model": "cvss",
            "cvss_score": result["severity"],
            "threat": result["threat"],
            "nvt_oid": result["oid"],
            "nvt_family": result["family"],
            "qod": result["qod"],
            "port": result["port"],
            "protocol": result["protocol"],
            "cve_ids": result["cves"],
            "solution_available": bool(result["solution"]),
        }
        evidence = (
            f"host={result['host']}; port={result['port']}/{result['protocol'] or ''}; "
            f"nvt_oid={result['oid']}; cvss={result['severity']}; "
            f"threat={result['threat']}; qod={result['qod']}; cves={cves or 'none'}"
        )
        description_parts = [
            result["summary"] or result["description"] or "OpenVAS reported a finding.",
            f"CVSS base score: {result['severity']:.1f}.",
        ]
        if result["solution"]:
            description_parts.append(f"Solution: {result['solution']}")
        if cves:
            description_parts.append(f"References: {cves}")

        db.add(
            SecurityFinding(
                tenant_id=tenant_id,
                asset_id=asset.id if asset else None,
                scan_job_id=job.id,
                observation_id=None,
                finding_type="vulnerability",
                title=title,
                description="\n\n".join(description_parts)[:MAX_DESCRIPTION_LENGTH],
                severity=severity,
                confidence=_confidence_for_qod(result["qod"]),
                status="unverified",
                source="openvas",
                evidence=evidence,
                risk_score=round(result["severity"] * 10),
                risk_level=severity,
                risk_factors=json.dumps(factors),
                cvss_score=result["severity"],
                cve=cves or None,
            )
        )
        created += 1

    if created:
        db.flush()
    return created


def run_openvas_scan_job(
    db: Session,
    job_id: int,
    *,
    timeout_seconds: int = 3600,
    poll_interval_seconds: int = 15,
    client_factory: Callable[[], OpenVASClient] | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    claimed: bool = False,
) -> ScanJob:
    """Execute one claimed OpenVAS job and persist its vulnerabilities."""
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if job is None:
        raise ScanExecutionError("Scan job not found")

    expected_status = "running" if claimed else "pending"
    if job.status != expected_status:
        raise ScanExecutionError(f"Scan job is not {expected_status}: {job.status}")
    if job.target_record is None or not job.target_record.is_active:
        raise ScanExecutionError("Scan target is missing or inactive")
    if not job.authorization_reference:
        raise ScanExecutionError("Scan job has no authorization reference")
    if job.scanner != "openvas":
        raise ScanExecutionError(f"Unsupported scanner: {job.scanner}")

    target = job.target_record.target
    validate_scan_target(target)

    client: OpenVASClient | None = None
    remote_target_id: str | None = None
    try:
        job.status = "running"
        job.progress = 20
        job.phase = "Connecting to OpenVAS"
        if job.started_at is None:
            job.started_at = datetime.now(timezone.utc)
        db.commit()

        client = (client_factory or _default_client_factory)()
        reference = job.authorization_reference
        target_id = client.create_target(
            f"nexguard-{job.id}-{target}"[:120],
            [target],
            comment=f"NexGuard scan job {job.id}, authorization {reference}",
        )
        remote_target_id = target_id

        job.progress = 30
        job.phase = "Creating OpenVAS task"
        db.commit()

        task_id = client.create_task(
            f"nexguard-task-{job.id}-{target}"[:120],
            target_id,
            comment=f"Authorization {reference}",
        )
        job.external_task_id = task_id
        db.commit()

        client.start_task(task_id)
        job.progress = 35
        job.phase = "OpenVAS scan running"
        db.commit()

        deadline = clock() + timeout_seconds
        report_id: str | None = None
        state = "Unknown"
        while True:
            state, report_id = client.get_task_state(task_id)
            if state in SUCCESSFUL_TASK_STATES:
                break
            if state in FAILED_TASK_STATES:
                raise ScanExecutionError(f"OpenVAS task ended with status: {state}")
            if clock() >= deadline:
                try:
                    client.stop_task(task_id)
                except Exception:  # best effort; keep the original error
                    pass
                raise ScanExecutionError(
                    f"OpenVAS scan exceeded {timeout_seconds} seconds and was stopped"
                )
            job.progress = min(85, job.progress + 1)
            job.phase = f"OpenVAS scan running ({state})"
            db.commit()
            sleep(poll_interval_seconds)

        if not report_id:
            raise ScanExecutionError("OpenVAS finished without a report identifier")

        job.external_report_id = report_id
        job.progress = 90
        job.phase = "Importing OpenVAS report"
        db.commit()

        report_xml = client.get_report_xml(report_id)
        created = _persist_openvas_findings(
            db, job, parse_openvas_report(report_xml)
        )

        job.status = "completed"
        job.progress = 100
        job.phase = f"Completed ({created} findings)"
        job.error_message = None
    except Exception as exc:
        job.status = "failed"
        job.progress = 100
        job.phase = "Scan failed"
        job.error_message = str(exc)[-4000:]
    finally:
        if client is not None:
            if not settings.OPENVAS_KEEP_REMOTE_OBJECTS:
                try:
                    if job.external_task_id:
                        client.delete_task(job.external_task_id)
                    if remote_target_id:
                        client.delete_target(remote_target_id)
                except Exception:
                    pass
            try:
                client.close()
            except Exception:
                pass
        job.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(job)

    return job
