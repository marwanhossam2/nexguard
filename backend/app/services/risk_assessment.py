"""Deterministic exposure-risk scoring for open-port observations.

This is deliberately *not* a vulnerability score. Until CVE/CVSS/EPSS data is
integrated (Phase 2 remainder), NexGuard prioritizes confirmed exposures using
the sensitivity of the observed service and the business context of the asset.
The output is explainable: every point is listed in ``factors``.
"""

from dataclasses import dataclass
from typing import Any, Optional

# Baseline points for commonly exposed services (highest of port/service wins).
PORT_BASE_SCORES: dict[int, int] = {
    21: 35,    # ftp
    22: 15,    # ssh
    23: 50,    # telnet
    25: 20,    # smtp
    53: 5,     # dns
    80: 15,    # http
    110: 20,   # pop3
    135: 35,   # msrpc
    139: 45,   # netbios
    143: 20,   # imap
    389: 25,   # ldap
    443: 5,    # https
    445: 45,   # smb
    1433: 30,  # mssql
    1521: 30,  # oracle
    3306: 30,  # mysql
    3389: 45,  # rdp
    5432: 30,  # postgresql
    5900: 40,  # vnc
    6379: 40,  # redis
    8080: 15,  # http-alt
    8443: 5,   # https-alt
    9200: 40,  # elasticsearch
    27017: 40, # mongodb
}

SERVICE_BASE_SCORES: dict[str, int] = {
    "ftp": 35,
    "ssh": 15,
    "telnet": 50,
    "smtp": 20,
    "domain": 5,
    "http": 15,
    "pop3": 20,
    "msrpc": 35,
    "netbios-ssn": 45,
    "imap": 20,
    "ldap": 25,
    "https": 5,
    "microsoft-ds": 45,
    "ms-sql-s": 30,
    "oracle": 30,
    "mysql": 30,
    "ms-wbt-server": 45,
    "postgresql": 30,
    "vnc": 40,
    "redis": 40,
    "http-alt": 15,
    "elasticsearch": 40,
    "mongodb": 40,
}

DEFAULT_BASE_SCORE = 20
UNKNOWN_SERVICE_POINTS = 5
VERSION_DISCLOSED_POINTS = 5

CRITICALITY_POINTS = {
    "low": 0,
    "medium": 10,
    "high": 20,
    "critical": 30,
}
DEFAULT_CRITICALITY = "unknown"
DEFAULT_CRITICALITY_POINTS = 10

CLASSIFICATION_POINTS = {
    "public": 0,
    "internal": 5,
    "confidential": 10,
    "restricted": 15,
}
DEFAULT_CLASSIFICATION = "unknown"
DEFAULT_CLASSIFICATION_POINTS = 5


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: str
    factors: dict[str, Any]


def risk_level_for(score: int) -> str:
    """Map a 0-100 score to a risk band."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 20:
        return "low"
    return "informational"


def _base_score(port: Optional[int], service: Optional[str]) -> int:
    port_score = PORT_BASE_SCORES.get(port, 0) if port is not None else 0
    service_score = SERVICE_BASE_SCORES.get((service or "").lower(), 0)
    known_scores = [score for score in (port_score, service_score) if score > 0]
    return max(known_scores) if known_scores else DEFAULT_BASE_SCORE


def assess_exposure_risk(
    *,
    port: Optional[int],
    service: Optional[str],
    product: Optional[str] = None,
    version: Optional[str] = None,
    asset_criticality: Optional[str] = None,
    asset_classification: Optional[str] = None,
    max_cvss_score: Optional[float] = None,
    max_epss_score: Optional[float] = None,
    is_kev: bool = False,
    matched_cves: Optional[list[str]] = None,
) -> RiskAssessment:
    """Score one open-port or vulnerability exposure and explain the result."""
    base = _base_score(port, service)

    normalized_service = (service or "").lower()
    unknown_service_points = (
        UNKNOWN_SERVICE_POINTS
        if not normalized_service or normalized_service == "unknown"
        else 0
    )

    criticality = (asset_criticality or DEFAULT_CRITICALITY).lower()
    criticality_points = CRITICALITY_POINTS.get(
        criticality, DEFAULT_CRITICALITY_POINTS
    )

    classification = (asset_classification or DEFAULT_CLASSIFICATION).lower()
    classification_points = CLASSIFICATION_POINTS.get(
        classification, DEFAULT_CLASSIFICATION_POINTS
    )

    version_disclosed = bool(product or version)
    version_points = VERSION_DISCLOSED_POINTS if version_disclosed else 0

    cve_points = round(max(0.0, min(10.0, float(max_cvss_score))) * 2.5) if max_cvss_score is not None else 0
    epss_points = round(max(0.0, min(1.0, float(max_epss_score))) * 10.0) if max_epss_score is not None else 0
    kev_points = 15 if is_kev else 0

    raw_score = (
        base
        + unknown_service_points
        + criticality_points
        + classification_points
        + version_points
        + cve_points
        + epss_points
        + kev_points
    )
    score = max(0, min(100, raw_score))

    factors: dict[str, Any] = {
        "port": port,
        "service": service,
        "base_score": base,
        "unknown_service_points": unknown_service_points,
        "asset_criticality": criticality,
        "criticality_points": criticality_points,
        "asset_classification": classification,
        "classification_points": classification_points,
        "version_disclosed": version_disclosed,
        "version_points": version_points,
        "matched_cves": matched_cves or [],
        "max_cvss": max_cvss_score,
        "epss": max_epss_score,
        "cisa_kev": bool(is_kev),
        "cve_points": cve_points,
        "epss_points": epss_points,
        "kev_points": kev_points,
        "total_score": score,
    }
    return RiskAssessment(score=score, level=risk_level_for(score), factors=factors)
        "unknown_service_points": unknown_service_points,
        "asset_criticality": criticality,
        "criticality_points": criticality_points,
        "asset_classification": classification,
        "classification_points": classification_points,
        "version_disclosed": version_disclosed,
        "version_points": version_points,
        "total_score": score,
    }
    return RiskAssessment(score=score, level=risk_level_for(score), factors=factors)
