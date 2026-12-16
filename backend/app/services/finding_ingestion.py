"""Convert verified tool observations into explicitly unverified findings."""

import json

from sqlalchemy.orm import Session

from app.models.cyber_asset import CyberAsset
from app.models.scan_job import ScanJob
from app.models.security_finding import SecurityFinding
from app.services.cve_enrichment import CveEnrichmentService
from app.services.risk_assessment import assess_exposure_risk


def resolve_asset_for_identifiers(
    db: Session,
    tenant_id: int,
    identifiers: tuple[str, ...],
    cache: dict[str, CyberAsset | None],
) -> CyberAsset | None:
    """Resolve a tenant-scoped asset by an exact network identifier.

    Nmap reports the addresses it actually reached, while a target may be
    registered by hostname. The scan target is used as a fallback identifier so
    hostname-based scans still link to the intended asset.
    """
    for identifier in identifiers:
        if not identifier:
            continue
        if identifier not in cache:
            cache[identifier] = (
                db.query(CyberAsset)
                .filter(
                    CyberAsset.tenant_id == tenant_id,
                    CyberAsset.network_identifier == identifier,
                )
                .first()
            )
        if cache[identifier] is not None:
            return cache[identifier]
    return None


def generate_exposure_findings(db: Session, job_id: int) -> list[SecurityFinding]:
    """Create one exposure finding per open-port observation.

    Each finding keeps the raw observation as evidence and receives an
    explainable exposure-risk score based on service sensitivity and the
    matched asset's criticality/classification. It is not a vulnerability
    finding and remains ``unverified`` until an analyst reviews it.
    """
    job = db.query(ScanJob).filter(ScanJob.id == job_id).first()
    if job is None or job.target_record is None:
        return []

    findings: list[SecurityFinding] = []
    existing_ids = {
        finding.observation_id
        for finding in db.query(SecurityFinding)
        .filter(SecurityFinding.scan_job_id == job_id)
        .all()
    }
    asset_cache: dict[str, CyberAsset | None] = {}
    enrichment_svc = CveEnrichmentService()

    for observation in job.observations:
        if (
            observation.id in existing_ids
            or observation.state != "open"
            or observation.port is None
        ):
            continue

        asset = resolve_asset_for_identifiers(
            db,
            job.target_record.tenant_id,
            (observation.host, job.target_record.target),
            asset_cache,
        )
        cve_info = enrichment_svc.enrich(
            db,
            cpe=getattr(observation, "cpe", None),
            product=observation.product,
            version=observation.version,
        )
        assessment = assess_exposure_risk(
            port=observation.port,
            service=observation.service,
            product=observation.product,
            version=observation.version,
            asset_criticality=asset.criticality if asset else None,
            asset_classification=asset.classification if asset else None,
            max_cvss_score=cve_info.max_cvss_score,
            max_epss_score=cve_info.max_epss_score,
            is_kev=cve_info.is_kev,
            matched_cves=cve_info.cve_ids,
        )

        service_label = observation.service or "unknown service"
        protocol = observation.protocol or "unknown protocol"
        title = f"Open {protocol}/{observation.port} service on {observation.host}"
        description = (
            f"Nmap observed an open {protocol} port {observation.port} on "
            f"{observation.host} ({service_label}). Exposure risk: "
            f"{assessment.level} ({assessment.score}/100). This is an exposure "
            "observation, not proof of a vulnerability."
        )
        evidence = (
            f"host={observation.host}; protocol={protocol}; port={observation.port}; "
            f"state={observation.state}; service={service_label}; "
            f"product={observation.product or ''}; version={observation.version or ''}"
        )
        finding = SecurityFinding(
            tenant_id=job.target_record.tenant_id,
            asset_id=asset.id if asset else None,
            scan_job_id=job.id,
            observation_id=observation.id,
            finding_type="exposure",
            title=title,
            description=description,
            severity="informational",
            confidence="high",
            status="unverified",
            source=job.scanner,
            evidence=evidence,
            risk_score=assessment.score,
            risk_level=assessment.level,
            risk_factors=json.dumps(assessment.factors),
            cpe=cve_info.cpe,
            cve_ids=cve_info.cve_ids or None,
            cve=", ".join(cve_info.cve_ids[:10]) if cve_info.cve_ids else None,
            max_cvss_score=cve_info.max_cvss_score,
            cvss_score=cve_info.max_cvss_score,
            cvss_vector=cve_info.cvss_vector,
            max_epss_score=cve_info.max_epss_score,
            is_kev=cve_info.is_kev,
        )
        db.add(finding)
        findings.append(finding)

    if findings:
        db.flush()
    return findings
