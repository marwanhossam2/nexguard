"""Automated tests for local-first CVE, CVSS, EPSS, and CISA KEV enrichment."""

from app.core.config import settings
from app.models.cve_cache import CveCache
from app.models.cyber_asset import CyberAsset
from app.models.scan_job import ScanJob
from app.models.scan_observation import ScanObservation
from app.models.scan_target import ScanTarget
from app.models.security_finding import SecurityFinding
from app.services.cve_enrichment import CveEnrichmentService, normalize_cpe_and_key
from app.services.finding_ingestion import generate_exposure_findings
from app.services.nmap_scanner import parse_nmap_xml
from app.services.risk_assessment import assess_exposure_risk
from tests.helpers import auth_headers, create_role, create_tenant, create_user

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="10.10.30.10" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0">
          <cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="8080">
        <state state="open"/>
        <service name="http-alt"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_nmap_cpe_extraction_and_versionless_skip():
    obs = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert len(obs) == 2
    assert obs[0]["cpe"] == "cpe:/a:igor_sysoev:nginx:1.18.0"
    assert obs[1]["cpe"] is None

    norm_cpe, key = normalize_cpe_and_key(
        cpe=obs[0]["cpe"], product=obs[0]["product"], version=obs[0]["version"]
    )
    assert norm_cpe and norm_cpe.startswith("cpe:2.3:a:igor_sysoev:nginx:1.18.0")
    assert key == norm_cpe

    # Versionless service without CPE must be skipped
    assert normalize_cpe_and_key(cpe=None, product="nginx", version=None) == (None, None)


def test_cve_enrichment_cache_hit_and_offline_mode(db_session, monkeypatch):
    calls = {"count": 0}

    def fake_http_get(url, headers, timeout):
        calls["count"] += 1
        if "nvd.nist.gov" in url:
            return {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2021-23017",
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "cvssData": {
                                            "baseScore": 8.1,
                                            "vectorString": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                        }
                                    }
                                ]
                            },
                        }
                    }
                ]
            }
        if "epss" in url:
            return {"data": [{"cve": "CVE-2021-23017", "epss": "0.85"}]}
        if "known_exploited" in url:
            return {"vulnerabilities": [{"cveID": "CVE-2021-23017"}]}
        return {}

    monkeypatch.setattr(settings, "CVE_OFFLINE_MODE", False)
    svc = CveEnrichmentService(http_get=fake_http_get)

    res1 = svc.enrich(
        db_session, cpe="cpe:/a:igor_sysoev:nginx:1.18.0", product="nginx", version="1.18.0"
    )
    assert res1.cve_ids == ["CVE-2021-23017"]
    assert res1.max_cvss_score == 8.1
    assert res1.max_epss_score == 0.85
    assert res1.is_kev is True
    assert res1.from_cache is False
    assert calls["count"] == 3

    # Second lookup hits PostgreSQL/SQLite cache without HTTP calls
    res2 = svc.enrich(
        db_session, cpe="cpe:/a:igor_sysoev:nginx:1.18.0", product="nginx", version="1.18.0"
    )
    assert res2.from_cache is True
    assert calls["count"] == 3

    # Offline mode with uncached product returns empty gracefully
    monkeypatch.setattr(settings, "CVE_OFFLINE_MODE", True)
    res_off = svc.enrich(db_session, product="custom_app", version="0.1")
    assert res_off.cve_ids == []
    assert res_off.is_kev is False


def test_composite_risk_scoring_with_cvss_epss_kev():
    assessment = assess_exposure_risk(
        port=443,
        service="https",
        product="nginx",
        version="1.18.0",
        asset_criticality="high",
        asset_classification="confidential",
        max_cvss_score=9.8,
        max_epss_score=0.9,
        is_kev=True,
        matched_cves=["CVE-2024-9999"],
    )
    assert assessment.score == 90
    assert assessment.level == "critical"
    assert assessment.factors["cisa_kev"] is True
    assert assessment.factors["matched_cves"] == ["CVE-2024-9999"]


def test_finding_ingestion_remains_unverified_and_filterable(client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "CVE_OFFLINE_MODE", True)
    tenant = create_tenant(db_session, "CVE Tenant", "cve-t")
    role = create_role(db_session, tenant, "Analyst", {"findings": {"read"}})
    user = create_user(db_session, tenant, role, "cve-analyst")

    asset = CyberAsset(
        name="Edge Proxy",
        asset_type="server",
        criticality="high",
        network_identifier="10.10.30.10",
        tenant_id=tenant.id,
    )
    target = ScanTarget(
        name="Edge",
        target="10.10.30.10",
        authorization_reference="AUTH-CVE-1",
        tenant_id=tenant.id,
    )
    db_session.add_all([asset, target])
    db_session.flush()

    job = ScanJob(
        scanner="nmap",
        status="running",
        target_id=target.id,
        requested_by=user.id,
        authorization_reference="AUTH-CVE-1",
    )
    db_session.add(job)
    db_session.flush()

    db_session.add(
        CveCache(
            lookup_key="cpe:2.3:a:igor_sysoev:nginx:1.18.0:*:*:*:*:*:*:*",
            cves_json=["CVE-2021-23017"],
            max_cvss_score=8.1,
            cvss_vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            max_epss_score=0.85,
            is_kev=True,
        )
    )
    obs = ScanObservation(
        job_id=job.id,
        host="10.10.30.10",
        port=443,
        protocol="tcp",
        state="open",
        service="https",
        product="nginx",
        version="1.18.0",
        cpe="cpe:/a:igor_sysoev:nginx:1.18.0",
    )
    db_session.add(obs)
    db_session.commit()

    created = generate_exposure_findings(db_session, job.id)
    assert len(created) == 1
    assert created[0].status == "unverified"
    assert created[0].is_kev is True

    resp = client.get(
        "/api/v1/findings/?is_kev=true&min_cvss=7.0",
        headers=auth_headers(user),
    )
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    assert data[0]["is_kev"] is True
    assert data[0]["cve_ids"] == ["CVE-2021-23017"]
