"""Idempotent ResultIngestor mapping AgntX-Hunter framework-v4.db into NexGuard."""

from dataclasses import dataclass
import json
from pathlib import Path
import sqlite3
from typing import Any, Optional
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.audit.service import record_audit
from app.models.cyber_asset import CyberAsset
from app.models.nipe_job import NipeJob
from app.models.pentest import PentestTest
from app.models.security_finding import SecurityFinding
from app.services.finding_ingestion import resolve_asset_for_identifiers
from app.services.risk_assessment import assess_exposure_risk

VERIFICATION_TIERS = {
    "poc_verified",
    "replay_stable",
    "not_reproduced",
    "inconclusive",
    "blocked",
    "error",
    "unsupported",
}

SEVERITY_TO_CVSS = {
    "critical": 9.5,
    "high": 7.8,
    "medium": 5.3,
    "low": 3.1,
    "informational": 0.0,
}


@dataclass(frozen=True)
class IngestionSummary:
    imported: int
    updated: int
    total: int


def _extract_host(target: str) -> str:
    if "://" in target:
        return (urlsplit(target).hostname or target).lower()
    return target.split(":")[0].lower()


def _map_verification_tier(status: Optional[str], verdict: Optional[str]) -> str:
    for candidate in (verdict, status):
        if candidate and candidate in VERIFICATION_TIERS:
            return candidate
    if status == "specialist_validated":
        return "inconclusive"
    return "inconclusive"


class ResultIngestor:
    """Reads completed AgntX-Hunter findings into NexGuard with pending_review enforcement."""

    def ingest(
        self,
        db: Session,
        nipe_job: NipeJob,
        framework_db_path: Path,
        *,
        actor_user_id: Optional[int] = None,
    ) -> IngestionSummary:
        if not framework_db_path.exists():
            return IngestionSummary(imported=0, updated=0, total=0)

        conn = sqlite3.connect(f"file:{framework_db_path.as_posix()}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                """
                SELECT f.*,
                       v.verdict AS latest_verdict,
                       v.reason AS verification_reason,
                       e.id AS ev_id,
                       e.sha256 AS ev_sha256,
                       e.relative_path AS ev_relative_path,
                       e.bytes AS ev_bytes
                FROM findings f
                LEFT JOIN verification_runs v
                  ON v.id = (
                      SELECT vr.id FROM verification_runs vr
                      WHERE vr.finding_id = f.id
                      ORDER BY vr.created_at DESC LIMIT 1
                  )
                LEFT JOIN evidence e ON e.id = COALESCE(v.evidence_id, f.evidence_id)
                ORDER BY f.created_at ASC
                """
            ).fetchall()
        finally:
            conn.close()

        asset_cache: dict[str, CyberAsset | None] = {}
        imported = 0
        updated = 0

        for row in rows:
            row_dict = dict(row)
            ext_id = str(row_dict["id"])
            target_str = str(row_dict.get("target") or "")
            host = _extract_host(target_str)
            asset = resolve_asset_for_identifiers(
                db, nipe_job.tenant_id, (host, target_str), asset_cache
            )

            severity = (row_dict.get("severity") or "medium").lower()
            if severity not in SEVERITY_TO_CVSS:
                severity = "medium"
            tier = _map_verification_tier(
                row_dict.get("status"), row_dict.get("latest_verdict")
            )
            family = row_dict.get("family") or "unknown"

            approx_cvss = SEVERITY_TO_CVSS[severity]
            assessment = assess_exposure_risk(
                port=None,
                service="https" if "https://" in target_str else "http",
                asset_criticality=asset.criticality if asset else None,
                asset_classification=asset.classification if asset else None,
                max_cvss_score=approx_cvss if tier in ("poc_verified", "replay_stable") else None,
            )

            evidence_bundle: dict[str, Any] = {
                "agntx_finding_id": ext_id,
                "family": family,
                "target": target_str,
                "affected_parameter": row_dict.get("affected_parameter"),
                "http_method": row_dict.get("http_method"),
                "root_cause": row_dict.get("root_cause"),
                "impact": row_dict.get("impact"),
                "reproduction_steps": row_dict.get("reproduction_steps"),
                "verification_reason": row_dict.get("verification_reason"),
                "artifact": (
                    {
                        "id": row_dict.get("ev_id"),
                        "sha256": row_dict.get("ev_sha256"),
                        "relative_path": row_dict.get("ev_relative_path"),
                        "bytes": row_dict.get("ev_bytes"),
                    }
                    if row_dict.get("ev_id")
                    else None
                ),
            }

            existing = (
                db.query(SecurityFinding)
                .filter(
                    SecurityFinding.tenant_id == nipe_job.tenant_id,
                    SecurityFinding.engagement_id == nipe_job.engagement_id,
                    SecurityFinding.external_finding_id == ext_id,
                )
                .first()
            )

            description_parts = [
                f"NIPE specialist ({family}) finding on {target_str}.",
                f"Verification tier: {tier}.",
            ]
            if row_dict.get("root_cause"):
                description_parts.append(f"Root cause: {row_dict['root_cause']}")
            if row_dict.get("impact"):
                description_parts.append(f"Impact: {row_dict['impact']}")
            description = " ".join(description_parts)

            if existing is None:
                finding = SecurityFinding(
                    tenant_id=nipe_job.tenant_id,
                    asset_id=asset.id if asset else None,
                    scan_job_id=None,
                    nipe_job_id=nipe_job.id,
                    engagement_id=nipe_job.engagement_id,
                    external_finding_id=ext_id,
                    finding_type="vulnerability",
                    title=str(row_dict.get("title") or f"{family} finding on {target_str}")[:255],
                    description=description,
                    severity=severity,
                    confidence="high" if tier == "poc_verified" else "medium",
                    # Enforce human-in-the-loop: never auto-approve NIPE findings.
                    status="pending_review",
                    source="nipe_agntx",
                    evidence=json.dumps(evidence_bundle, ensure_ascii=False),
                    verification_tier=tier,
                    specialist_family=family,
                    evidence_bundle=evidence_bundle,
                    cwe=row_dict.get("cwe"),
                    risk_score=assessment.score,
                    risk_level=assessment.level,
                    risk_factors=json.dumps(assessment.factors),
                )
                db.add(finding)
                db.add(
                    PentestTest(
                        engagement_id=nipe_job.engagement_id,
                        tenant_id=nipe_job.tenant_id,
                        title=finding.title,
                        technique=f"nipe:{family}",
                        target=target_str[:255],
                        status="failed" if tier in ("poc_verified", "replay_stable") else "passed",
                        severity=severity,
                        evidence=json.dumps(evidence_bundle, ensure_ascii=False)[:20000],
                    )
                )
                imported += 1
            else:
                existing.nipe_job_id = nipe_job.id
                existing.verification_tier = tier
                existing.evidence_bundle = evidence_bundle
                existing.evidence = json.dumps(evidence_bundle, ensure_ascii=False)
                existing.risk_score = assessment.score
                existing.risk_level = assessment.level
                existing.risk_factors = json.dumps(assessment.factors)
                if existing.status not in ("verified", "false_positive", "accepted", "remediated"):
                    existing.status = "pending_review"
                updated += 1

        db.commit()
        record_audit(
            action="nipe_findings_ingested",
            resource="nipe_job",
            resource_id=nipe_job.id,
            user_id=actor_user_id or nipe_job.requested_by,
            tenant_id=nipe_job.tenant_id,
            details={
                "engagement_id": nipe_job.engagement_id,
                "imported": imported,
                "updated": updated,
            },
            db=db,
        )
        return IngestionSummary(imported=imported, updated=updated, total=imported + updated)
