"""Exposure-risk scoring tests."""

import json

from app.services.risk_assessment import assess_exposure_risk, risk_level_for


def test_https_on_unknown_asset_is_low_risk():
    assessment = assess_exposure_risk(port=443, service="https")

    # base 5 + unknown criticality 10 + unknown classification 5
    assert assessment.score == 20
    assert assessment.level == "low"
    assert assessment.factors["base_score"] == 5
    assert assessment.factors["version_disclosed"] is False


def test_version_disclosure_adds_points():
    without_version = assess_exposure_risk(port=443, service="https")
    with_version = assess_exposure_risk(
        port=443, service="https", product="nginx", version="1.25"
    )

    assert with_version.score == without_version.score + 5
    assert with_version.factors["version_disclosed"] is True


def test_critical_business_context_raises_exposure_risk():
    assessment = assess_exposure_risk(
        port=23,
        service="telnet",
        product="BusyBox",
        version="1.36",
        asset_criticality="critical",
        asset_classification="restricted",
    )

    assert assessment.score == 100
    assert assessment.level == "critical"
    assert assessment.factors["asset_criticality"] == "critical"
    assert assessment.factors["asset_classification"] == "restricted"
    assert assessment.factors["total_score"] == 100

    # Factors are JSON-serializable so they can be persisted verbatim.
    assert json.loads(json.dumps(assessment.factors))["port"] == 23


def test_unknown_service_and_default_port_are_not_understated():
    assessment = assess_exposure_risk(port=9999, service=None)

    assert assessment.factors["base_score"] == 20
    assert assessment.factors["unknown_service_points"] == 5
    assert assessment.score == 40
    assert assessment.level == "medium"


def test_risk_level_thresholds():
    assert risk_level_for(0) == "informational"
    assert risk_level_for(19) == "informational"
    assert risk_level_for(20) == "low"
    assert risk_level_for(39) == "low"
    assert risk_level_for(40) == "medium"
    assert risk_level_for(59) == "medium"
    assert risk_level_for(60) == "high"
    assert risk_level_for(79) == "high"
    assert risk_level_for(80) == "critical"
    assert risk_level_for(100) == "critical"
